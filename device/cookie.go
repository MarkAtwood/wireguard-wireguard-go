/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/suite"

	wolfSSL "github.com/wolfssl/go-wolfssl"
)

/* The mac1 and mac2 keys, the MAC algorithm and the length of the mac1 and mac2
 * fields all come from the suite in force for the packet being handled. None of
 * it can be hardcoded: the fields are hash-sized, so a suite naming SHA-384 has
 * 48-byte fields, and every offset here is measured from the end of the packet.
 *
 * Hardcoding SHA-256 was not merely inflexible. The generator and the checker
 * were wrong in the same way, so they agreed with each other, and a SHA-384
 * handshake would have appeared to succeed while mac1 was written across the
 * mac1/mac2 field boundary. That symmetry is what made the bug invisible.
 */

// cookieSecretSize is the length of the responder's rotating cookie secret. It
// keys a MAC, so it is a parameter of its own and follows neither the cookie's
// length nor any suite.
const cookieSecretSize = 32

// errCookieUninitialized is reported when cookie state is used before Init has
// given it a static public key.
var errCookieUninitialized = errors.New("cookie state has no public key")

// cookieKeys are the quantities the cookie mechanism derives from one static
// public key under one suite.
//
// They are immutable once derived, so a caller that takes a reference under the
// lock may use it after releasing the lock.
type cookieKeys struct {
	// mac1 keys the MAC over a handshake message up to its mac1 field. HMAC
	// accepts a key of any length, so this is the whole digest.
	mac1 []byte
	// encryption keys the AEAD that wraps a cookie in a reply.
	encryption []byte
	// macSize is the length of the mac1 and mac2 fields. It is the suite's
	// hash size, which is the quantity wire.Layout.MACSize is derived from, so
	// offsets computed from it land on the fields the wire codec encoded.
	macSize int
}

// cookieKeyCache holds the keys derived from one static public key, per suite.
//
// A device may speak several suites, each naming its own hash, so a single
// fixed-size key will not do. Keys are cached under the suite's handshake name,
// which is what distinguishes one set of primitives from another.
//
// The cache does no locking of its own. It lives inside a CookieChecker or a
// CookieGenerator and is guarded by that value's lock, the same lock that
// guards the cookie state beside it. Sharing the lock is what makes a reset
// serialize against a derivation: keys derived from a public key that Init has
// since replaced must never reach a caller.
type cookieKeyCache struct {
	pk      NoisePublicKey
	bySuite map[string]*cookieKeys
}

// reset points the cache at a new static public key and drops everything
// derived from the previous one.
func (c *cookieKeyCache) reset(pk NoisePublicKey) {
	c.pk = pk
	c.bySuite = make(map[string]*cookieKeys)
}

// lookup returns the keys already derived for s, or nil.
func (c *cookieKeyCache) lookup(s *suite.Suite) *cookieKeys {
	return c.bySuite[string(s.Name())]
}

// derive computes and caches the keys for s.
func (c *cookieKeyCache) derive(s *suite.Suite) (*cookieKeys, error) {
	if c.bySuite == nil {
		return nil, errCookieUninitialized
	}
	if s.AEADKeySize <= 0 {
		return nil, fmt.Errorf("the suite's aead key length is %d: %w", s.AEADKeySize, errKeySize)
	}

	// From the suite rather than from its hash. Stock WireGuard hashes to 32
	// bytes and fills its MAC fields with 16, so reading the field width off
	// the hash is only right for the suites that happen to agree.
	macSize := s.MACSize
	if macSize <= 0 {
		return nil, fmt.Errorf("the suite's mac is %d bytes: %w", macSize, errKeySize)
	}

	mac1Key, err := cookieLabelHash(s, WGLabelMAC1, c.pk)
	if err != nil {
		return nil, err
	}

	cookieKey, err := cookieLabelHash(s, WGLabelCookie, c.pk)
	if err != nil {
		return nil, err
	}
	// The cookie encryption key is the digest cut to the AEAD's key length,
	// because it is handed to the AEAD as that key. For a 32-byte digest and
	// AES-256 that is the whole digest; for SHA-384 it is the first 32 of 48.
	// A digest shorter than the key is rejected rather than stretched, since
	// stretching would invent key material the name does not describe.
	if len(cookieKey) < s.AEADKeySize {
		return nil, fmt.Errorf("the suite's hash gives %d bytes, its aead key is %d: %w",
			len(cookieKey), s.AEADKeySize, errKeySize)
	}

	k := &cookieKeys{
		mac1:       mac1Key,
		encryption: cookieKey[:s.AEADKeySize],
		macSize:    macSize,
	}
	c.bySuite[string(s.Name())] = k
	return k, nil
}

// cookieLabelHash is H_s(label || pk), the shape both cookie keys take.
//
// It hashes with the suite's own hash rather than calling wolfCrypt, so a build
// without SHA-256 compiled in still derives the keys its suites name.
func cookieLabelHash(s *suite.Suite, label string, pk NoisePublicKey) ([]byte, error) {
	h := s.NewHash()
	defer closeHash(h)
	if _, err := h.Write([]byte(label)); err != nil {
		return nil, fmt.Errorf("hashing the %q label: %w", label, err)
	}
	if _, err := h.Write(pk.Bytes()); err != nil {
		return nil, fmt.Errorf("hashing the static key under %q: %w", label, err)
	}
	out := h.Sum(nil)
	// A failed digest here is a zero cookie or mac1 key, which both peers
	// would compute identically, so the MAC would verify and the flood
	// mitigation would be keyed with a constant.
	if err := suite.HashErr(h); err != nil {
		return nil, fmt.Errorf("finalising the %q hash: %w", label, err)
	}
	return out, nil
}

// suiteMAC computes the suite's keyed MAC over in.
//
// NewMAC, not NewHMAC. These are the mac1, mac2 and cookie MACs, and in stock
// WireGuard they are keyed BLAKE2s-128 while the key derivation is
// HMAC-BLAKE2s. Using NewHMAC here would compute a correct MAC of the wrong
// construction, and the only symptom would be a peer rejecting mac1.
func suiteMAC(s *suite.Suite, key, in []byte) ([]byte, error) {
	h, err := s.NewMAC(key)
	if err != nil {
		return nil, fmt.Errorf("keying the cookie mac: %w", err)
	}
	// This is the leak-critical site: CheckMAC1 reaches it for every inbound
	// handshake datagram that passes the length gate, before the rate limiter
	// and before any authentication, and it computes the MAC before comparing
	// it, so an invalid mac1 allocates a context too.
	defer closeHash(h)
	if _, err := h.Write(in); err != nil {
		return nil, fmt.Errorf("updating the cookie mac: %w", err)
	}
	out := h.Sum(nil)
	if err := suite.HashErr(h); err != nil {
		return nil, fmt.Errorf("finalising the cookie mac: %w", err)
	}
	return out, nil
}

// fieldMAC computes the MAC that fills a mac1 or mac2 field of size bytes.
//
// The length has to match the field rather than merely cover it. Every offset
// in this file comes from the suite's hash size, while NewHash and NewHMAC are
// independent fields of a Suite, so a registration whose MAC disagrees with its
// hash would have the MAC compared against, or written over, the wrong bytes.
func fieldMAC(s *suite.Suite, key, in []byte, size int) ([]byte, error) {
	mac, err := suiteMAC(s, key, in)
	if err != nil {
		return nil, err
	}
	if len(mac) != size {
		return nil, fmt.Errorf("the suite's mac is %d bytes, its mac fields are %d: %w",
			len(mac), size, errKeySize)
	}
	return mac, nil
}

// errShortForMACs reports a message that cannot hold the suite's two MAC
// fields. Offsets are measured back from the end of the packet, so this must be
// rejected before any of them are computed.
func errShortForMACs(msg []byte, macSize int) error {
	return fmt.Errorf("message is %d bytes, too short for two %d-byte mac fields: %w",
		len(msg), macSize, errKeySize)
}

type CookieChecker struct {
	sync.RWMutex
	keyCache cookieKeyCache
	mac2     struct {
		secret    [cookieSecretSize]byte
		secretSet time.Time
	}
	/* One DRBG for the life of this checker, rather than one per call.
	 *
	 * Both random values the cookie mechanism needs are generated on the
	 * under-load path: the reply nonce for every reply, and the mac2 secret
	 * when it rotates. wc_InitRng runs wc_GenerateSeed, Hash_DRBG_Instantiate
	 * and the health-test KATs on every call, which measured 7.4 to 8.7
	 * microseconds against 0.9 to 1.1 for generating from a live one -- paid
	 * on the one path that only runs when the device is already resource
	 * stressed, and reachable by any off-path sender who knows this device's
	 * public static key, since mac1 is keyed on it
	 * (WOLFGUARD-AGILITY-ru33.27).
	 *
	 * Its own mutex, not the RWMutex above: WC_RNG is not safe for
	 * concurrent use and CreateReply generates the nonce while holding only
	 * a read lock, which permits concurrent readers. rngMu is the innermost
	 * lock in this file -- nothing taken while it is held reaches back for
	 * the checker's own lock.
	 *
	 * A POINTER to its own allocation, not an inline field. wc_RNG_GenerateBlock
	 * takes the context by pointer, and a pointer to a field of this struct is
	 * an interior pointer into the Device object, whose pointer map is full of
	 * Go pointers -- which cgo refuses with "argument of cgo function has Go
	 * pointer to unpinned Go pointer". Observed as a panic recovered by
	 * CreateReply and reported as a seal failure. new() gives the C struct an
	 * allocation of its own, holding no Go pointers. */
	rngMu sync.Mutex
	rng   *wolfSSL.WC_RNG
}

// randomBytes fills out from this checker's DRBG, instantiating it on first
// use.
//
// Lazy rather than in Init because Init runs on every key and suite change and
// the DRBG does not depend on either, so re-instantiating there would pay the
// cost again for nothing and need the old context freed first.
//
// Wc_InitRng's return is checked. It was discarded at all three of this
// build's RNG sites, and an uninstantiated context handed to
// Wc_RNG_GenerateBlock is exactly the case where a plausible-looking buffer is
// not random.
func (st *CookieChecker) randomBytes(out []byte) error {
	st.rngMu.Lock()
	defer st.rngMu.Unlock()

	if st.rng == nil {
		rng := new(wolfSSL.WC_RNG)
		if ret := wolfSSL.Wc_InitRng(rng); ret < 0 {
			return fmt.Errorf("instantiating the cookie drbg: %w", wcRNGErr(ret))
		}
		st.rng = rng
	}
	if ret := wolfSSL.Wc_RNG_GenerateBlock(st.rng, out, len(out)); ret < 0 {
		return fmt.Errorf("generating %d random bytes: %w", len(out), wcRNGErr(ret))
	}
	return nil
}

// Close releases the checker's DRBG. A Device holds exactly one checker, so
// this runs once per device rather than per packet.
func (st *CookieChecker) Close() {
	st.rngMu.Lock()
	defer st.rngMu.Unlock()
	if st.rng != nil {
		wolfSSL.Wc_FreeRng(st.rng)
		st.rng = nil
	}
}

// errRNG marks a failure of the random number generator, which is this
// build's defect or a broken entropy source rather than anything a packet
// caused.
var errRNG = errors.New("the random number generator failed")

// wcRNGErr carries wolfCrypt's own code, which is what distinguishes a missing
// entropy source from a failed health test. errors.New("RNG failed") threw
// that away at all three sites.
func wcRNGErr(ret int) error {
	return fmt.Errorf("wolfcrypt returned %d: %w", ret, errRNG)
}

type CookieGenerator struct {
	sync.RWMutex
	keyCache cookieKeyCache
	mac2     struct {
		// cookie is MAC-sized, so it is a slice rather than an array, for
		// the same reason lastMAC1 is: the length is the suite's.
		cookie      []byte
		cookieSet   time.Time
		hasLastMAC1 bool
		// lastMAC1 is hash-sized, so it is a slice rather than an array.
		lastMAC1 []byte
	}
}

func (st *CookieChecker) Init(pk NoisePublicKey) {
	st.Lock()
	defer st.Unlock()

	st.keyCache.reset(pk)
	st.mac2.secretSet = time.Time{}
}

// keys returns the keys for s, deriving them the first time s is seen.
//
// Lookup is the common path and takes only the read lock; the write lock is
// taken to derive, and the lookup is repeated under it because another
// goroutine may have derived the same suite's keys in between.
func (st *CookieChecker) keys(s *suite.Suite) (*cookieKeys, error) {
	if s == nil || s.NewHash == nil || s.NewMAC == nil || s.NewCookieAEAD == nil {
		return nil, errNoSuite
	}

	st.RLock()
	k := st.keyCache.lookup(s)
	st.RUnlock()
	if k != nil {
		return k, nil
	}

	st.Lock()
	defer st.Unlock()

	if k := st.keyCache.lookup(s); k != nil {
		return k, nil
	}
	return st.keyCache.derive(s)
}

// cookie computes the cookie bound to src under the current secret.
//
// The caller holds st's lock. The secret rotates, and a cookie computed partly
// before and partly after a rotation would verify against neither.
// A cookie is a whole MAC output, not a truncation of one. This used to cut it
// to a fixed 32 bytes, which is right only for the suites whose MAC happens to
// be 32: it made a SHA-384 cookie 32 bytes where the kernel's is 48, and would
// have made a stock WireGuard cookie 32 where stock's is 16, framing an 80 byte
// cookie reply against stock's 64.
func (st *CookieChecker) cookie(s *suite.Suite, src []byte) ([]byte, error) {
	return fieldMAC(s, st.mac2.secret[:], src, s.MACSize)
}

// CheckMAC1 holds no lock of its own. The mac1 key used to be mutable state of
// st, written by Init; it is now an immutable entry of the key cache, which
// keys took under the lock, and nothing else here reads st.
func (st *CookieChecker) CheckMAC1(s *suite.Suite, msg []byte) bool {
	keys, err := st.keys(s)
	if err != nil {
		return false
	}

	smac2 := len(msg) - keys.macSize
	smac1 := smac2 - keys.macSize
	if smac1 < 0 {
		return false
	}

	mac1, err := fieldMAC(s, keys.mac1, msg[:smac1], keys.macSize)
	if err != nil {
		return false
	}

	return wolfSSL.ConstantCompare(mac1, msg[smac1:smac2], keys.macSize) == 1
}

func (st *CookieChecker) CheckMAC2(s *suite.Suite, msg, src []byte) bool {
	keys, err := st.keys(s)
	if err != nil {
		return false
	}

	smac2 := len(msg) - keys.macSize
	if smac2 < keys.macSize {
		return false
	}

	st.RLock()
	defer st.RUnlock()

	if time.Since(st.mac2.secretSet) > CookieRefreshTime {
		return false
	}

	// derive cookie key

	cookie, err := st.cookie(s, src)
	if err != nil {
		return false
	}

	// calculate mac of packet (including mac1)

	mac2, err := fieldMAC(s, cookie, msg[:smac2], keys.macSize)
	if err != nil {
		return false
	}

	return wolfSSL.ConstantCompare(mac2, msg[smac2:], keys.macSize) == 1
}

func (st *CookieChecker) CreateReply(
	s *suite.Suite,
	msg []byte,
	recv uint32,
	src []byte,
) (reply *MessageCookieReply, err error) {
	/* The cookie AEAD's Seal below panics on a wolfCrypt failure, because
	 * cipher.AEAD gives it no error return, and this runs in RoutineHandshake
	 * -- a goroutine with no recover, so a panic exits the process.
	 *
	 * The whole path is PRE-AUTHENTICATION: mac1 is keyed on this device's
	 * public static key, so any off-path sender computes it with no key
	 * material, and mac2 must fail before a sender holds a cookie. So an
	 * unauthenticated sender that knows the public key floods the device into
	 * under-load and the first cookie reply kills the daemon.
	 *
	 * A refused reply is the correct failure: the sender simply gets no
	 * cookie. accept() also trial-seals the cookie AEAD so such a suite is
	 * never served, but this is the guard that makes the path non-fatal if
	 * anything reaches it anyway. */
	/* errAEADConstruction, not errNoSuite. The suite is present and correct
	 * here; what failed is the cipher inside it, and errNoSuite is documented
	 * as a peer being given no suite to use -- which points an operator at
	 * the configuration rather than at the build. This is the same condition
	 * aeadSeal and trialSeal recover, and the log-level classifier matches
	 * identity on errAEADConstruction (WOLFGUARD-AGILITY-ru33.12). */
	defer func() {
		if r := recover(); r != nil {
			reply, err = nil, fmt.Errorf("suite %q could not seal a cookie reply: %v: %w",
				s.Name(), r, errAEADConstruction)
		}
	}()

	keys, err := st.keys(s)
	if err != nil {
		return nil, err
	}

	smac2 := len(msg) - keys.macSize
	smac1 := smac2 - keys.macSize
	if smac1 < 0 {
		return nil, errShortForMACs(msg, keys.macSize)
	}

	st.RLock()

	// refresh cookie secret

	if time.Since(st.mac2.secretSet) > CookieRefreshTime {
		st.RUnlock()
		st.Lock()
		if err := st.randomBytes(st.mac2.secret[:]); err != nil {
			st.Unlock()
			return nil, err
		}
		st.mac2.secretSet = time.Now()
		st.Unlock()
		st.RLock()
	}

	defer st.RUnlock()

	// derive cookie

	cookie, err := st.cookie(s, src)
	if err != nil {
		return nil, err
	}

	// encrypt cookie

	/* Sealed with the suite's AEAD rather than a hardcoded AES-GCM, for the
	 * reason the handshake and the transport phase are: a suite that names a
	 * cipher has to be the cipher that runs. The nonce is the AEAD's own
	 * length, which is what makes a reply's size follow the suite. */
	aead, err := s.NewCookieAEAD(keys.encryption)
	if err != nil {
		return nil, fmt.Errorf("constructing the cookie cipher: %w", err)
	}

	reply = new(MessageCookieReply)
	reply.Type = MessageCookieReplyType
	reply.Receiver = recv
	reply.Nonce = make([]byte, aead.NonceSize())

	/* A fresh random nonce per reply. The key is derived from the responder's
	 * static public key, so it is the same for every reply this device ever
	 * sends, and the nonce is the only thing keeping those invocations apart. */
	if err := st.randomBytes(reply.Nonce); err != nil {
		return nil, err
	}

	/* The additional data is the mac1 the responder saw, which binds the reply
	 * to the message that provoked it. */
	reply.Cookie = aead.Seal(nil, reply.Nonce, cookie, msg[smac1:smac2])

	return reply, nil
}

func (st *CookieGenerator) Init(pk NoisePublicKey) {
	st.Lock()
	defer st.Unlock()

	st.keyCache.reset(pk)
	st.resetMAC2Locked()
}

// ResetForSuiteChange discards the mac2 state that belongs to the suite the
// peer has just left.
//
// Everything in mac2 is suite-scoped even though the keys beside it are
// cached per suite: the cookie is the previous suite's MAC width, and
// lastMAC1 is the mac1 of a message framed under the previous suite.
//
// Carried across a change, both produce a syntactically valid wrong answer
// rather than an error. AddMacs would key mac2 with the old suite's cookie and
// ask for the new suite's width -- HMAC and keyed BLAKE2s both take arbitrary
// key lengths, so it succeeds -- and the responder, computing the cookie under
// the new suite, rejects it, dropping the handshake under load. ConsumeReply
// would pass the old suite's mac1 as the AEAD's additional data, so a genuine
// cookie reply fails to decrypt.
//
// It self-heals in a round trip, which is why this is a lost handshake per
// suite change under load rather than a lasting failure. Clearing it costs
// nothing: a fresh cookie is requested when one is needed.
func (st *CookieGenerator) ResetForSuiteChange() {
	st.Lock()
	defer st.Unlock()
	st.resetMAC2Locked()
}

// resetMAC2Locked clears every suite-scoped mac2 field. Must be called with
// st held for writing.
//
// Init used to clear only cookieSet, which left hasLastMAC1 true and
// lastMAC1 populated, so after SetPrivateKey a mac1 from the previous
// identity was still the additional data until the next AddMacs.
func (st *CookieGenerator) resetMAC2Locked() {
	st.mac2.cookie = nil
	st.mac2.cookieSet = time.Time{}
	st.mac2.hasLastMAC1 = false
	st.mac2.lastMAC1 = nil
}

// keys returns the keys for s, deriving them the first time s is seen. It locks
// as CookieChecker.keys does.
func (st *CookieGenerator) keys(s *suite.Suite) (*cookieKeys, error) {
	if s == nil || s.NewHash == nil || s.NewMAC == nil || s.NewCookieAEAD == nil {
		return nil, errNoSuite
	}

	st.RLock()
	k := st.keyCache.lookup(s)
	st.RUnlock()
	if k != nil {
		return k, nil
	}

	st.Lock()
	defer st.Unlock()

	if k := st.keyCache.lookup(s); k != nil {
		return k, nil
	}
	return st.keyCache.derive(s)
}

func (st *CookieGenerator) ConsumeReply(s *suite.Suite, msg *MessageCookieReply) bool {
	keys, err := st.keys(s)
	if err != nil {
		return false
	}

	st.Lock()
	defer st.Unlock()

	if !st.mac2.hasLastMAC1 {
		return false
	}

	aead, err := s.NewCookieAEAD(keys.encryption)
	if err != nil {
		return false
	}
	if len(msg.Nonce) != aead.NonceSize() {
		return false
	}

	/* An authentication failure and a reply framed under the wrong suite are
	 * both just a dropped reply: the initiator retries without a cookie and the
	 * responder issues another. */
	cookie, err := aead.Open(nil, msg.Nonce, msg.Cookie, st.mac2.lastMAC1)
	if err != nil {
		return false
	}
	if len(cookie) != s.MACSize {
		return false
	}

	st.mac2.cookieSet = time.Now()
	// Replaced rather than copied into: the slice is MAC-sized, and a device
	// that accepts two suites can hold cookies of two lengths over its life.
	st.mac2.cookie = cookie
	return true
}

// AddMacs fills the mac1 and mac2 fields at the end of an encoded handshake
// message, under the suite that message was framed with.
//
// mac2 is left zero unless this generator holds a current cookie, which is the
// ordinary case: a responder only issues one under load.
//
// On error msg may already have been partly written, so a caller must discard
// the message rather than send it. mac2 covers mac1, so mac1 has to be in the
// buffer before mac2 can be computed over it, and making the write atomic would
// mean staging a copy of the field or restoring it on failure.
//
// What makes that unnecessary is the callers, not the arithmetic. Both send.go
// sites pass a buffer allocated for this one message rather than a pooled one,
// and both discard it if this returns an error, so a partial write is never
// observed. The residual is that lastMAC1 may hold the mac1 of a message that
// was never sent, which costs one cookie reply that fails to decrypt and a
// handshake retry.
//
// It used NOT to be safe to argue that a failing mac2 would have failed as
// mac1 first, because the two were keyed differently: mac1 with the full
// digest, so hash-sized, and mac2 with the cookie, which was a fixed 32. Under
// SHA-384 that made them 48 and 32, so a backend enforcing a minimum key
// length could accept the first and refuse the second.
//
// The cookie is now a whole MAC output, so both keys are MAC-sized in every
// suite and the asymmetry is gone. The argument is still not leaned on: keying
// is the only real failure source in fieldMAC, since hash.Hash.Write does not
// error and both calls check against the same length, and a backend is free to
// fail for its own reasons.
func (st *CookieGenerator) AddMacs(s *suite.Suite, msg []byte) error {
	keys, err := st.keys(s)
	if err != nil {
		return err
	}

	smac2 := len(msg) - keys.macSize
	smac1 := smac2 - keys.macSize
	if smac1 < 0 {
		return errShortForMACs(msg, keys.macSize)
	}

	st.Lock()
	defer st.Unlock()

	// set mac1

	mac1, err := fieldMAC(s, keys.mac1, msg[:smac1], keys.macSize)
	if err != nil {
		return err
	}
	copy(msg[smac1:smac2], mac1)

	// The cookie reply authenticates the mac1 the responder saw, so the
	// initiator keeps it to decrypt that reply. It is hash-sized, and the
	// append reuses the buffer across messages.
	st.mac2.lastMAC1 = append(st.mac2.lastMAC1[:0], mac1...)
	st.mac2.hasLastMAC1 = true

	// set mac2

	if time.Since(st.mac2.cookieSet) > CookieRefreshTime {
		return nil
	}

	// mac2 covers mac1, which is already in place above.
	mac2, err := fieldMAC(s, st.mac2.cookie[:], msg[:smac2], keys.macSize)
	if err != nil {
		return err
	}
	copy(msg[smac2:], mac2)

	return nil
}
