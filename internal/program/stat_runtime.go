package program

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"
)

// One shared array value holds the remaining run budget, a zero row large
// enough for any table, then each dynamic table's successful insert count
// and one reservation counter per slot. Only a miss needs this array.
type runtimeKeys struct {
	fd       int
	offset   uint32
	inserted *int64
	scanned  int64
	width    int
	protocol string
}

func (st *statTable) dynamic() bool { return st.group != nil && st.group.runtime != nil }

func (run *statRun) hasArgKey() bool {
	if run != nil {
		for _, st := range run.tables {
			if st.group != nil && st.group.args != nil {
				return true
			}
		}
	}
	return false
}

func (p *Probe) createKeyState() error {
	run := p.plan.stat
	var size uint32
	for _, st := range run.tables {
		if st.dynamic() {
			size = max(size, 8+st.table.ValueSize())
		}
	}
	if size == 0 {
		return nil
	}
	for _, st := range run.tables {
		if st.dynamic() {
			st.group.runtime.offset = size
			size += uint32(run.limit+1) * 8
		}
	}
	m, err := p.newStatMap(&ebpf.MapSpec{Name: "ninja_key_state", Type: ebpf.Array, KeySize: 4, ValueSize: size, MaxEntries: 1, Flags: unix.BPF_F_MMAPABLE})
	if err != nil {
		return err
	}
	// The Go and BPF sides must reserve rows atomically. A map lookup
	// followed by a userspace update could overwrite an observer's change.
	b, err := unix.Mmap(m.FD(), 0, int(size), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("mapping key counters: %w", err)
	}
	run.keyState = b
	binary.NativeEndian.PutUint64(b, uint64(*run.keyRows))
	run.keyRows = (*int64)(unsafe.Pointer(&b[0]))
	for _, st := range run.tables {
		if st.dynamic() {
			r := st.group.runtime
			r.fd = m.FD()
			r.inserted = (*int64)(unsafe.Pointer(&b[r.offset]))
		}
	}
	return nil
}

// Called under the same probe lock as reads and follower admission.
func (run *statRun) closeKeyState() error {
	for _, st := range run.tables {
		if st.dynamic() {
			st.group.runtime.inserted = nil
		}
	}
	run.keyRows = new(int64)
	return unix.Munmap(run.keyState)
}

type runtimeKey struct {
	Slot, Other uint32
	Low, High   uint64
}

func (g *statGrouping) mapKey(slot int, k StatKey) any {
	if g.runtime == nil {
		return k.words(slot)
	}
	key := runtimeKey{Slot: uint32(slot), Low: uint64(k.Value), High: k.High}
	if k.Other {
		key.Other = 1
	}
	return key
}

// Keys are inserted with NOEXIST and never removed or replaced. This keeps
// every NextKey cursor valid. Merge into the per-slot sets, never sum during
// the walk. Inserts in buckets already visited advance the count beyond the
// watermark sampled before the walk, forcing another walk on the next read.
func (st *statTable) discoverKeys() error {
	g := st.group
	r := g.runtime
	if r.inserted == nil {
		return errors.New("counter table closed")
	}
	n := atomic.LoadInt64(r.inserted)
	if n == r.scanned {
		return nil
	}
	var cursor any
	var key runtimeKey
	for i := uint32(0); ; i++ {
		err := st.table.NextKey(cursor, &key)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			break
		}
		if err != nil {
			return err
		}
		if i >= st.table.MaxEntries() || int(key.Slot) >= len(g.keys) || g.keys[key.Slot] == nil {
			return errors.New("invalid counter key walk")
		}
		cursor = &key
		if key.Other == 0 {
			g.keys[key.Slot][g.decodeKey(key)] = true
		}
	}
	total := 0
	for _, keys := range g.keys {
		if keys != nil {
			total += len(keys) - 1
		}
	}
	if int64(total) < n {
		return fmt.Errorf("found %d of at least %d counter keys", total, n)
	}
	r.scanned = n
	return nil
}

func (g *statGrouping) decodeKey(raw runtimeKey) StatKey {
	k := StatKey{Value: int64(raw.Low), High: raw.High, Wide: g.runtime.width > 64}
	if g.args != nil {
		arg := g.args[raw.Slot]
		k.Unsigned = k.Value < 0 && !arg.Signed
		if arg.RetSigned {
			k.Name = statErrnoName(k.Value)
		}
		return k
	}
	k.Unsigned = k.Value < 0
	var b [16]byte
	binary.BigEndian.PutUint64(b[:], raw.High)
	binary.BigEndian.PutUint64(b[8:], raw.Low)
	if strings.HasSuffix(g.by, "]") {
		return k
	}
	switch g.runtime.protocol {
	case "ipv4", "dhcp", "arp", "rarp":
		if g.runtime.width == 32 && (g.runtime.protocol != "dhcp" || strings.HasSuffix(g.by, "addr")) {
			k.Address = netip.AddrFrom4([4]byte(b[12:])).String()
		}
	case "ipv6", "icmp6", "srv6":
		if g.runtime.width == 128 {
			k.Address = netip.AddrFrom16(b).String()
		}
	}
	if g.runtime.width == 48 && slices.Contains([]string{"eth", "arp", "rarp", "dhcp", "stp", "lacp"}, g.runtime.protocol) {
		k.Address = net.HardwareAddr(b[10:]).String()
	}
	return k
}

// The low word remains a JSON number, including unsigned values above
// MaxInt64. A wide key always includes the high word, even when zero.
func (k StatKey) MarshalJSON() ([]byte, error) {
	var value any = k.Value
	if k.Unsigned || k.Wide {
		value = uint64(k.Value)
	}
	var hi *uint64
	if k.Wide {
		hi = &k.High
	}
	return json.Marshal(struct {
		Value   any     `json:"value"`
		Name    string  `json:"name,omitempty"`
		High    *uint64 `json:"value_hi,omitempty"`
		Address string  `json:"address,omitempty"`
	}{value, k.Name, hi, k.Address})
}

// pktSetKeyFloor through -17 are dead after the filter, including the
// scratch pointer. Keep the saved arguments, verdict, tags and results live.
const runtimeKeyBase = pktSetKeyFloor

func (g *statGrouping) loadRuntimeKey(slot int, other string) asm.Instructions {
	const base = runtimeKeyBase
	var ins asm.Instructions
	if g.args != nil {
		a := g.args[slot]
		if a.Deref {
			ins = emitArgMemberLoad(a.Index, a.Offset, a.Size, a.Signed, other)
		} else {
			ins = asm.Instructions{asm.LoadMem(asm.R2, asm.R10, -48, asm.DWord)}
			ins = append(ins, emitIntArgLoad(asm.R2, a.Index, a.Offset, a.Size, a.Signed)...)
		}
		ins = append(ins, asm.StoreImm(asm.R10, base+4, 0, asm.Word))
	} else {
		// Kunai zeroes both words of a missing field. Set Other from the
		// presence bit so the first lookup finds the preseeded fallback.
		// Branching here multiplies verifier paths across grouped tables.
		i := g.keyIndex
		ins = asm.Instructions{
			asm.LoadMem(asm.R2, asm.R10, g.packet.Present, asm.DWord),
			asm.RSh.Imm(asm.R2, int32(i)), asm.And.Imm(asm.R2, 1), asm.Xor.Imm(asm.R2, 1),
			asm.StoreMem(asm.R10, base+4, asm.R2, asm.Word),
			asm.LoadMem(asm.R3, asm.R10, g.packet.Offsets[i], asm.DWord),
		}
	}
	high := asm.Mov.Imm(asm.R2, 0)
	if g.runtime.width > 64 {
		high = asm.LoadMem(asm.R2, asm.R10, g.packet.HighOffsets[g.keyIndex], asm.DWord)
	}
	return append(ins,
		asm.StoreMem(asm.R10, base+8, asm.R3, asm.DWord),
		high, asm.StoreMem(asm.R10, base+16, asm.R2, asm.DWord),
	)
}

func (g *statGrouping) emitRuntimeLookup(fd, slot int, suffix string) asm.Instructions {
	const base = runtimeKeyBase
	found, other := "stat_found"+suffix, "stat_other"+suffix
	lookup := asm.Instructions{asm.LoadMapPtr(asm.R1, fd), asm.Mov.Reg(asm.R2, asm.R10), asm.Add.Imm(asm.R2, int32(base)), asm.FnMapLookupElem.Call()}
	ins := asm.Instructions{asm.StoreImm(asm.R10, base, int64(slot), asm.Word)}
	if !g.limited[slot] {
		ins = append(ins, g.loadRuntimeKey(slot, other)...)
		ins = append(ins, lookup...)
		ins = append(ins, asm.JNE.Imm(asm.R0, 0, found))
		ins = append(ins, g.insertRuntimeKey(fd, slot, suffix)...)
		// A racing CPU may have won. Re-read on success and on failure.
		retry := slices.Clone(lookup)
		retry[0] = retry[0].WithSymbol("stat_retry" + suffix)
		ins = append(ins, retry...)
		ins = append(ins, asm.JNE.Imm(asm.R0, 0, found))
	}
	ins = append(ins,
		asm.StoreImm(asm.R10, base+4, 1, asm.Word).WithSymbol(other),
		asm.Mov.Imm(asm.R3, 0),
		asm.StoreMem(asm.R10, base+8, asm.R3, asm.DWord),
		asm.StoreMem(asm.R10, base+16, asm.R3, asm.DWord),
	)
	ins = append(ins, lookup...)
	return append(ins, asm.JEq.Imm(asm.R0, 0, "exit"), asm.Mov.Imm(asm.R1, 1).WithSymbol(found), asm.StoreXAdd(asm.R0, asm.R1, asm.DWord))
}

// Reserve first to bound concurrent inserts. Release both reservations on
// EEXIST, ENOMEM or recursion failure. Never spin inside a tracing program.
func (g *statGrouping) insertRuntimeKey(fd, slot int, suffix string) asm.Instructions {
	r := g.runtime
	local := asm.LoadMapValue(asm.R1, r.fd, r.offset+8*uint32(1+slot))
	global := asm.LoadMapValue(asm.R1, r.fd, 0)
	fetch := asm.FetchAdd.Mem(asm.R1, asm.R2, asm.DWord, 0)
	// As for CmpXchg in emitExtreme, set the atomic operation explicitly.
	fetch.Constant = int64(asm.FetchAdd >> 8)
	return asm.Instructions{
		local, asm.LoadMem(asm.R2, asm.R1, 0, asm.DWord), asm.JGE.Imm(asm.R2, int32(g.limit), "stat_other"+suffix),
		global, asm.LoadMem(asm.R2, asm.R1, 0, asm.DWord), asm.JSLE.Imm(asm.R2, 0, "stat_other"+suffix),
		asm.Mov.Imm(asm.R2, -1), fetch, asm.JSLE.Imm(asm.R2, 0, "stat_release_run"+suffix),
		local, asm.Mov.Imm(asm.R2, 1), fetch, asm.JGE.Imm(asm.R2, int32(g.limit), "stat_release_slot"+suffix),
		asm.Mov.Reg(asm.R2, asm.R10), asm.Add.Imm(asm.R2, int32(runtimeKeyBase)),
		asm.LoadMapValue(asm.R3, r.fd, 8), asm.Mov.Imm(asm.R4, unix.BPF_NOEXIST),
		asm.LoadMapPtr(asm.R1, fd), asm.FnMapUpdateElem.Call(),
		asm.JNE.Imm(asm.R0, 0, "stat_release_slot"+suffix),
		asm.LoadMapValue(asm.R1, r.fd, r.offset), asm.Mov.Imm(asm.R2, 1), asm.StoreXAdd(asm.R1, asm.R2, asm.DWord),
		asm.Ja.Label("stat_retry" + suffix),
		local.WithSymbol("stat_release_slot" + suffix), asm.Mov.Imm(asm.R2, -1), asm.StoreXAdd(asm.R1, asm.R2, asm.DWord),
		global.WithSymbol("stat_release_run" + suffix), asm.Mov.Imm(asm.R2, 1), asm.StoreXAdd(asm.R1, asm.R2, asm.DWord),
	}
}
