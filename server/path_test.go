// Copyright 2026 Abhinav Gautam
// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/cB-Sigma/enip"
	"github.com/cB-Sigma/enip/server"
)

var dint = enip.Type{Code: enip.TypeDINT}

// Presses[2] of { DINT ID; Zone Zones[3] { DINT Low; BOOL Hot, Alarm; DINT Parts[3] } }
// with every DINT a different value: its own offset in the tag, in words.
func newPresses(t *testing.T) (*server.Server, *enip.Client) {
	t.Helper()
	s := server.New()
	zone := server.StructDef{Name: "Zone", Handle: 0x3001, Size: 20, Fields: []server.Field{
		{Name: "Low", Type: dint, Offset: 0},
		{Name: "Hot", Type: enip.Type{Code: enip.TypeBOOL}, Offset: 4, Bit: 0},
		{Name: "Alarm", Type: enip.Type{Code: enip.TypeBOOL}, Offset: 4, Bit: 1},
		{Name: "Parts", Type: dint, Offset: 8, Array: 3},
	}}
	press := server.StructDef{Name: "Press", Handle: 0x3002, Size: 64, Fields: []server.Field{
		{Name: "ID", Type: dint, Offset: 0},
		{Name: "Zones", Type: enip.Type{Code: enip.TypeStruct, Handle: 0x3001}, Offset: 4, Array: 3},
	}}
	for _, d := range []server.StructDef{zone, press} {
		if err := s.CheckStruct(d); err != nil {
			t.Fatal(err)
		}
		s.DefineStruct(d)
	}
	var data []byte
	for i := range uint32(32) {
		data = binary.LittleEndian.AppendUint32(data, i)
	}
	typ := enip.Type{Code: enip.TypeStruct, Handle: 0x3002}
	s.SetTag("Presses", typ, 2, data)
	s.SetTag("Program:Main.Presses", typ, 2, append([]byte(nil), data...))
	s.SetTag("Levels", dint, 8, append([]byte(nil), data[:32]...))
	if err := s.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	c := &enip.Client{Addr: s.Addr(), Timeout: 2 * time.Second}
	t.Cleanup(func() { c.Close() })
	return s, c
}

// The index of each array on the way to a member picks that array's
// element (#11).
func TestMemberOfArrayElement(t *testing.T) {
	s, c := newPresses(t)
	words := func(press, zone, word int) uint32 { return uint32(16*press + 1 + 5*zone + word) }
	for _, scope := range []string{"", "Program:Main."} {
		for _, tc := range []struct {
			tag  string
			want uint32
		}{
			{"Presses[0].ID", 0},
			{"Presses[1].ID", 16},
			{"Presses[1].Zones[0].Low", words(1, 0, 0)},
			{"Presses[0].Zones[2].Low", words(0, 2, 0)},
			{"Presses[1].Zones[2].Low", words(1, 2, 0)},
			{"presses[1].zones[2].parts[1]", words(1, 2, 3)},
			{"Presses[0].Zones[1].Parts[2]", words(0, 1, 4)},
			// Without an index: the first element, as before.
			{"Presses.Zones.Parts", words(0, 0, 2)},
		} {
			_, b, err := c.ReadTag(ctx(t), scope+tc.tag, 1)
			if err != nil {
				t.Errorf("%s%s: %v, want %d", scope, tc.tag, err, tc.want)
			} else if got := binary.LittleEndian.Uint32(b); got != tc.want {
				t.Errorf("%s%s = %d, want %d", scope, tc.tag, got, tc.want)
			}
		}
	}
	// Several elements of an array member, and a whole structure.
	_, b, err := c.ReadTag(ctx(t), "Presses[1].Zones[1].Parts[1]", 2)
	if err != nil || len(b) != 8 || binary.LittleEndian.Uint32(b[4:]) != words(1, 1, 4) {
		t.Errorf("two parts: % x %v", b, err)
	}
	_, b, err = c.ReadTag(ctx(t), "Presses[1].Zones[2]", 1)
	if err != nil || binary.LittleEndian.Uint32(b[len(b)-20:]) != words(1, 2, 0) {
		t.Errorf("a zone: % x %v", b, err)
	}

	// A write changes that element and nothing else.
	before := append([]byte(nil), s.TagData("Presses")...)
	if err := c.WriteTag(ctx(t), "Presses[1].Zones[2].Parts[0]", dint, 1, []byte{77, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if err := c.WriteTag(ctx(t), "Presses[1].Zones[0].Alarm", enip.Type{Code: enip.TypeBOOL}, 1, []byte{1}); err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint32(before[4*words(1, 2, 2):], 77)
	before[4*words(1, 0, 1)] |= 2
	after := s.TagData("Presses")
	for i := range before {
		if before[i] != after[i] {
			t.Errorf("byte %d is %#x after the writes, want %#x", i, after[i], before[i])
		}
	}
}

// An index past the end, at any place, and a second index for one
// dimension are refused, never answered from another element.
func TestPathIndexRefused(t *testing.T) {
	_, c := newPresses(t)
	for tag, want := range map[string]byte{
		"Presses[2].ID":                enip.StatusVendor,
		"Presses[2].Zones[0].Low":      enip.StatusVendor,
		"Presses[1].Zones[3].Low":      enip.StatusVendor,
		"Presses[1].Zones[1].Parts[3]": enip.StatusVendor,
		"Presses[0].ID[1]":             enip.StatusVendor,
		"Presses[70000].ID":            enip.StatusVendor,
		"Levels[1].Low":                enip.StatusPathUnknown,
		"Presses[1].Nope":              enip.StatusPathUnknown,
		"Levels[1,2]":                  enip.StatusPathSegment,
		"Presses[1].Zones[1,2].Low":    enip.StatusPathSegment,
	} {
		_, b, err := c.ReadTag(ctx(t), tag, 1)
		var se *enip.Error
		if !errors.As(err, &se) || se.Status != want {
			t.Errorf("%s: % x %v, want status %#02x", tag, b, err, want)
		}
	}
	if _, b, err := c.ReadTag(ctx(t), "Levels[3]", 2); err != nil || binary.LittleEndian.Uint32(b) != 3 {
		t.Errorf("Levels[3]: % x %v", b, err)
	}
}
