// Runner-Up extension for exact-key readback and protected deny objects.
// Upstream wf source remains under its included BSD license.
package wf

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	exactFilterGet        = modfwpuclnt.NewProc("FwpmFilterGetByKey0")
	exactSublayerGet      = modfwpuclnt.NewProc("FwpmSubLayerGetByKey0")
	exactFilterSecurity   = modfwpuclnt.NewProc("FwpmFilterGetSecurityInfoByKey0")
	exactSublayerSecurity = modfwpuclnt.NewProc("FwpmSubLayerGetSecurityInfoByKey0")
)

func (s *Session) AddRestrictedSublayer(sl *Sublayer, sd *windows.SECURITY_DESCRIPTOR) error {
	if sl == nil || sl.ID.IsZero() || sd == nil || !sd.IsValid() {
		return fmt.Errorf("invalid restricted sublayer/ACL")
	}
	var a arena
	defer a.Dispose()
	return fwpmSubLayerAdd0(s.handle, toSublayer0(&a, sl), (*uintptr)(unsafe.Pointer(sd)))
}
func (s *Session) AddRestrictedBlock(r *Rule, sd *windows.SECURITY_DESCRIPTOR) error {
	if r == nil || r.ID.IsZero() || sd == nil || !sd.IsValid() || r.Action != ActionBlock {
		return fmt.Errorf("invalid restricted block/ACL")
	}
	var a arena
	defer a.Dispose()
	f, e := toFilter0(&a, r, s.layerTypes)
	if e != nil {
		return e
	}
	return fwpmFilterAdd0(s.handle, f, sd, &f.FilterID)
}
func (s *Session) RuleByKey(id RuleID) (*Rule, uint32, error) {
	var f *fwpmFilter0
	rc, _, _ := exactFilterGet.Call(uintptr(s.handle), uintptr(unsafe.Pointer(&id)), uintptr(unsafe.Pointer(&f)))
	if uint32(rc) != 0 {
		return nil, 0, syscall.Errno(uint32(rc))
	}
	if f == nil {
		return nil, 0, fmt.Errorf("missing rule readback")
	}
	defer fwpmFreeMemory0((*struct{})(unsafe.Pointer(&f)))
	if e := verifyExactAddressMasks(f); e != nil {
		return nil, 0, e
	}
	v, e := fromFilter0(&f, 1, s.layerTypes)
	if e != nil {
		return nil, 0, e
	}
	if len(v) != 1 {
		return nil, 0, fmt.Errorf("unexpected rule cardinality")
	}
	return v[0], uint32(f.Flags), nil
}

// The upstream IPv4 parser converts masks to prefix lengths using only
// trailing zeroes. Reject malformed raw masks before that conversion, so a
// noncontiguous or host-bit-containing mask cannot compare as a known prefix.
// The only caller expects two conditions, one local SID and one remote address.
func exactV4Mask(mask uint32) bool {
	host := ^mask
	return host&(host+1) == 0
}

func verifyExactAddressMasks(f *fwpmFilter0) error {
	if f.NumFilterConditions != 2 || f.FilterConditions == nil {
		return fmt.Errorf("unexpected exact rule condition count")
	}
	for _, c := range unsafe.Slice(f.FilterConditions, 2) {
		if c.FieldKey != FieldIPRemoteAddress {
			continue
		}
		switch c.Value.Type {
		case dataTypeV4AddrMask:
			mask := *(**fwpV4AddrAndMask)(unsafe.Pointer(&c.Value.Value))
			if mask == nil || !exactV4Mask(mask.Mask) || mask.Addr&^mask.Mask != 0 {
				return fmt.Errorf("noncanonical IPv4 address mask")
			}
		case dataTypeV6AddrMask:
			mask := *(**fwpV6AddrAndMask)(unsafe.Pointer(&c.Value.Value))
			if mask == nil || mask.PrefixLength > 128 {
				return fmt.Errorf("invalid IPv6 address mask")
			}
			// The caller compares the decoded prefix to its exact canonical
			// network address, including every bit and prefix length.
		case dataTypeUint32, dataTypeByteArray16:
			// Exact-host representation; the caller checks full-length prefix.
		default:
			return fmt.Errorf("unexpected exact remote-address value type")
		}
	}
	return nil
}

func (s *Session) SublayerByKey(id SublayerID) (*Sublayer, uint32, error) {
	var f *fwpmSublayer0
	rc, _, _ := exactSublayerGet.Call(uintptr(s.handle), uintptr(unsafe.Pointer(&id)), uintptr(unsafe.Pointer(&f)))
	if uint32(rc) != 0 {
		return nil, 0, syscall.Errno(uint32(rc))
	}
	if f == nil {
		return nil, 0, fmt.Errorf("missing sublayer readback")
	}
	defer fwpmFreeMemory0((*struct{})(unsafe.Pointer(&f)))
	v := fromSublayer0(&f, 1)
	if len(v) != 1 {
		return nil, 0, fmt.Errorf("unexpected sublayer cardinality")
	}
	return v[0], uint32(f.Flags), nil
}
func (s *Session) SecurityByKey(id windows.GUID, sublayer bool) (string, error) {
	proc := exactFilterSecurity
	if sublayer {
		proc = exactSublayerSecurity
	}
	var sd *windows.SECURITY_DESCRIPTOR
	var owner, group *windows.SID
	var dacl *windows.ACL
	rc, _, _ := proc.Call(uintptr(s.handle), uintptr(unsafe.Pointer(&id)), uintptr(windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION), uintptr(unsafe.Pointer(&owner)), uintptr(unsafe.Pointer(&group)), uintptr(unsafe.Pointer(&dacl)), 0, uintptr(unsafe.Pointer(&sd)))
	if uint32(rc) != 0 {
		return "", syscall.Errno(uint32(rc))
	}
	if sd == nil {
		return "", fmt.Errorf("missing security descriptor")
	}
	defer fwpmFreeMemory0((*struct{})(unsafe.Pointer(&sd)))
	if !sd.IsValid() {
		return "", fmt.Errorf("invalid security descriptor")
	}
	return sd.String(), nil
}
