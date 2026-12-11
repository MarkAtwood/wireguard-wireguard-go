/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"encoding/binary"
	"fmt"
	"sync"

	wolfSSL "github.com/wolfssl/go-wolfssl"
)

type IndexTableEntry struct {
	peer      *Peer
	handshake *Handshake
	keypair   *Keypair
}

type IndexTable struct {
	sync.RWMutex
	table map[uint32]IndexTableEntry
}

// randUint32 draws a fresh receiver index.
//
// Wc_InitRng's return is checked, and wolfCrypt's code is carried rather than
// collapsed into a bare string. In a FIPS port that code is what distinguishes
// DRBG_CONT_FIPS_E, a continuous health-test failure that is a module event an
// operator must report, from RNG_FAILURE_E for the entropy source and from
// DRBG_NO_SEED_CB. The fork's own suite packages check it; these device sites
// did not, inherited from the original port (WOLFGUARD-AGILITY-ru33.29).
//
// Ignoring it was not in fact unsafe here, and it is worth recording why
// rather than leaving the next reader to re-derive it. _InitRng sets
// rng->status to DRBG_NOT_INIT on entry and to DRBG_FAILED or DRBG_CONT_FAILED
// on every failure path, reaching DRBG_OK only where it also returns 0; under
// HAVE_HASHDRBG wc_RNG_GenerateBlock then answers RNG_FAILURE_E whenever
// status is not DRBG_OK. So the generate call caught it. That is a
// second-order guarantee inside a C dependency, and two build configurations
// do not provide it: HAVE_INTEL_RDRAND returns from
// wc_GenerateRand_IntelRD before consulting status, which is still safe
// because the buffer gets real entropy, and CUSTOM_RAND_GENERATE_BLOCK never
// consults status at all. Checking here does not depend on any of that.
//
// It is NOT given a long-lived DRBG, unlike the cookie path. A collision in a
// 2^32 space makes the caller's retry loop one iteration in practice, so this
// runs once per handshake rather than once per packet.
func randUint32() (uint32, error) {
	var integer [4]byte
	rng := new(wolfSSL.WC_RNG)
	if ret := wolfSSL.Wc_InitRng(rng); ret < 0 {
		return 0, fmt.Errorf("instantiating a drbg for a receiver index: %w", wcRNGErr(ret))
	}
	defer wolfSSL.Wc_FreeRng(rng)
	if ret := wolfSSL.Wc_RNG_GenerateBlock(rng, integer[:], len(integer[:])); ret < 0 {
		return 0, fmt.Errorf("generating a receiver index: %w", wcRNGErr(ret))
	}
	// Arbitrary endianness; both are intrinsified by the Go compiler.
	return binary.LittleEndian.Uint32(integer[:]), nil
}

func (table *IndexTable) Init() {
	table.Lock()
	defer table.Unlock()
	table.table = make(map[uint32]IndexTableEntry)
}

func (table *IndexTable) Delete(index uint32) {
	table.Lock()
	defer table.Unlock()
	delete(table.table, index)
}

func (table *IndexTable) SwapIndexForKeypair(index uint32, keypair *Keypair) {
	table.Lock()
	defer table.Unlock()
	entry, ok := table.table[index]
	if !ok {
		return
	}
	table.table[index] = IndexTableEntry{
		peer:      entry.peer,
		keypair:   keypair,
		handshake: nil,
	}
}

func (table *IndexTable) NewIndexForHandshake(peer *Peer, handshake *Handshake) (uint32, error) {
	for {
		// generate random index

		index, err := randUint32()
		if err != nil {
			return index, err
		}

		// check if index used

		table.RLock()
		_, ok := table.table[index]
		table.RUnlock()
		if ok {
			continue
		}

		// check again while locked

		table.Lock()
		_, found := table.table[index]
		if found {
			table.Unlock()
			continue
		}
		table.table[index] = IndexTableEntry{
			peer:      peer,
			handshake: handshake,
			keypair:   nil,
		}
		table.Unlock()
		return index, nil
	}
}

func (table *IndexTable) Lookup(id uint32) IndexTableEntry {
	table.RLock()
	defer table.RUnlock()
	return table.table[id]
}
