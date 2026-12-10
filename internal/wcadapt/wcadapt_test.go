package wcadapt

import (
	"bytes"
	"errors"
	"testing"
)

// TestSliceForAppend covers the function the transport paths' allocation-free
// behaviour rests on. It is byte-for-byte crypto/cipher's own sliceForAppend,
// so the cases are the ones that matter to the callers rather than a rederivation.
func TestSliceForAppend(t *testing.T) {
	t.Run("a dst with spare capacity does not allocate", func(t *testing.T) {
		buf := make([]byte, 4, 20)
		copy(buf, "KEEP")
		head, tail := SliceForAppend(buf, 10)
		if len(head) != 14 || len(tail) != 10 {
			t.Fatalf("head %d tail %d, want 14 and 10", len(head), len(tail))
		}
		if !bytes.HasPrefix(head, []byte("KEEP")) {
			t.Error("the existing bytes were not preserved")
		}
		// The tail must alias the original array, which is what makes an
		// in-place AEAD call allocation free.
		tail[0] = 0xAA
		if buf[:20][4] != 0xAA {
			t.Error("the tail does not alias dst's array, so callers would allocate")
		}
	})

	t.Run("a dst without room allocates and copies", func(t *testing.T) {
		buf := []byte("KEEP")
		// Which branch this subtest takes is a fact about the conversion's
		// capacity, not something the subtest's name can assert on its own.
		if cap(buf) >= len(buf)+10 {
			t.Fatalf("dst has cap %d, so 10 more bytes fit and this is the non-allocating path", cap(buf))
		}
		head, tail := SliceForAppend(buf, 10)
		if len(head) != 14 || len(tail) != 10 {
			t.Fatalf("head %d tail %d, want 14 and 10", len(head), len(tail))
		}
		if !bytes.HasPrefix(head, []byte("KEEP")) {
			t.Error("the existing bytes were not copied into the new array")
		}
		// The allocating path must return a FRESH array, which is the array
		// identity rather than the content: head and buf share only index 0,
		// since tail[0] is head[len(buf)] and no index of buf reaches it.
		if &head[0] == &buf[0] {
			t.Error("the new array aliases dst's, so appending would overwrite the caller's bytes")
		}
		head[0] = 0xBB
		if buf[0] == 0xBB {
			t.Error("a write through head reached dst's array")
		}
	})

	t.Run("a nil dst", func(t *testing.T) {
		head, tail := SliceForAppend(nil, 8)
		if len(head) != 8 || len(tail) != 8 {
			t.Fatalf("head %d tail %d, want 8 and 8", len(head), len(tail))
		}
	})

	t.Run("zero bytes appended", func(t *testing.T) {
		// The empty result, which is what an empty payload wants.
		head, tail := SliceForAppend(nil, 0)
		if len(head) != 0 || len(tail) != 0 {
			t.Fatalf("head %d tail %d, want 0 and 0", len(head), len(tail))
		}
		buf := make([]byte, 3, 9)
		head, tail = SliceForAppend(buf, 0)
		if len(head) != 3 || len(tail) != 0 {
			t.Fatalf("head %d tail %d, want 3 and 0", len(head), len(tail))
		}
	})

	t.Run("exactly the available capacity", func(t *testing.T) {
		buf := make([]byte, 2, 12)
		head, _ := SliceForAppend(buf, 10)
		if len(head) != 12 {
			t.Fatalf("head %d, want 12", len(head))
		}
		if cap(head) != 12 {
			t.Errorf("cap %d, want the original 12, so no allocation happened", cap(head))
		}
	})
}

// TestErr covers the diagnosis this package exists to share. Both backends had
// their own copy and only one explained NOT_COMPILED_IN, which was backwards:
// an --enable-fips build omits more algorithms, so the FIPS backend is where
// that answer matters most and was where it was missing.
func TestErr(t *testing.T) {
	sentinel := errors.New("backend sentinel")

	t.Run("NOT_COMPILED_IN is diagnosed", func(t *testing.T) {
		err := Err("Wc_Something", NotCompiledIn, sentinel)
		if !errors.Is(err, sentinel) {
			t.Error("the caller's sentinel is not reachable, so errors.Is cannot say which backend failed")
		}
		if !bytes.Contains([]byte(err.Error()), []byte("NOT_COMPILED_IN")) {
			t.Errorf("error %q does not name NOT_COMPILED_IN", err)
		}
		if !bytes.Contains([]byte(err.Error()), []byte("Wc_Something")) {
			t.Errorf("error %q does not name the operation", err)
		}
	})

	t.Run("any other code keeps the sentinel and the number", func(t *testing.T) {
		err := Err("Wc_Other", -42, sentinel)
		if !errors.Is(err, sentinel) {
			t.Error("the caller's sentinel is not reachable")
		}
		if bytes.Contains([]byte(err.Error()), []byte("NOT_COMPILED_IN")) {
			t.Errorf("error %q diagnoses NOT_COMPILED_IN for code -42", err)
		}
		if !bytes.Contains([]byte(err.Error()), []byte("-42")) {
			t.Errorf("error %q does not carry the return code", err)
		}
	})

	t.Run("two backends' sentinels stay distinguishable", func(t *testing.T) {
		// The reason Err takes the sentinel rather than owning one: a
		// package-local sentinel could not say which backend failed.
		other := errors.New("other backend")
		a := Err("op", NotCompiledIn, sentinel)
		if errors.Is(a, other) {
			t.Error("one backend's error matches another backend's sentinel")
		}
	})
}

func TestZero(t *testing.T) {
	b := []byte{1, 2, 3, 4}
	Zero(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("byte %d is %#x after Zero", i, v)
		}
	}
	Zero(nil) // must not panic
}
