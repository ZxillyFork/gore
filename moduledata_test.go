// Copyright (C) 2019-2026 GoRE Authors.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.
package gore

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestModuledata(t *testing.T) {
	r := require.New(t)

	cases := []struct {
		file                    string
		text, textLen           uint64
		noptrdata, noptrdataLen uint64
		data, dataLen           uint64
		bss, bssLen             uint64
		noptrbss, noptrbssLen   uint64
		gofunc                  uint64
	}{
		{"gold-linux-amd64-1.20.0", 0x00401000, 0x80f84, 0x515180, 0x105c0, 0x525740, 0x78f0, 0x52d040, 0x2dd60, 0x55ada0, 0x39d0, 0x4a1e88},
		{"gold-linux-amd64-1.16.0", 0x00401000, 0x98277, 0x00538020, 0xe2c4, 0x00546300, 0x7790, 0x0054daa0, 0x2d750, 0x0057b200, 0x5310, 0},
		{"gold-linux-amd64-1.8.0", 0x00401000, 0x7c7d0, 0x004f9000, 0x24c8, 0x004fb4e0, 0x1d10, 0x004fd200, 0x1a908, 0x00517b20, 0x46a0, 0},
		{"gold-linux-amd64-1.7.0", 0x00401000, 0x7d2a0, 0x004f8000, 0x2048, 0x004fa060, 0x1d70, 0x004fbde0, 0x1a910, 0x00516700, 0x4e80, 0},
		{"gold-linux-amd64-1.5.0", 0x00401000, 0xb15f0, 0x00590000, 0x1bc8, 0x00591be0, 0x2550, 0x00594140, 0x23bd8, 0x005b7d20, 0x4e40, 0},
		{"gold-linux-386-1.16.0", 0x08049000, 0x846d9, 0x0815a020, 0xdda4, 0x08167de0, 0x3c28, 0x0816ba20, 0x11cfc, 0x0817d720, 0x45e0, 0},
	}

	for _, test := range cases {
		t.Run("moduledata-"+test.file, func(t *testing.T) {
			f, err := Open(filepath.Join("testdata", "gold", test.file))
			r.NoError(err)
			defer func(f *GoFile) {
				_ = f.Close()
			}(f)

			md, err := f.Moduledata()
			r.NoError(err)

			mdSec := md.Text()
			r.Equal(test.text, mdSec.Address)
			r.Equal(test.textLen, mdSec.Length)

			mdSec = md.NoPtrData()
			r.Equal(test.noptrdata, mdSec.Address)
			r.Equal(test.noptrdataLen, mdSec.Length)

			mdSec = md.Data()
			r.Equal(test.data, mdSec.Address)
			r.Equal(test.dataLen, mdSec.Length)

			mdSec = md.Bss()
			r.Equal(test.bss, mdSec.Address)
			r.Equal(test.bssLen, mdSec.Length)

			mdSec = md.NoPtrBss()
			r.Equal(test.noptrbss, mdSec.Address)
			r.Equal(test.noptrbssLen, mdSec.Length)

			mdSec = md.PCLNTab()
			r.NotEqual(0, mdSec.Address)
			r.NotEqual(0, mdSec.Length)

			mdSec = md.ITabLinks()
			r.NotEqual(0, mdSec.Address)
			r.NotEqual(0, mdSec.Length)

			mdSec = md.FuncTab()
			r.NotEqual(0, mdSec.Address)
			r.NotEqual(0, mdSec.Length)

			r.Equal(test.gofunc, md.GoFuncValue())
		})
	}
}

func TestGo127PCLNSubtables(t *testing.T) {
	for _, arch := range []string{"386", "amd64"} {
		t.Run(arch, func(t *testing.T) {
			f, err := Open(filepath.Join("testdata", "gold", "gold-linux-"+arch+"-1.27.0"))
			require.NoError(t, err)
			defer f.Close()
			md, err := f.Moduledata()
			require.NoError(t, err)
			prev := f.GetPCLNTableAddr()
			for _, tab := range []ModuleDataSection{md.Funcnametab(), md.Cutab(), md.Filetab(), md.Pctab(), md.PCLNTab()} {
				require.Greater(t, tab.Address, prev)
				require.Positive(t, tab.Length)
				prev = tab.Address
			}
		})
	}
}

func TestValidWasmModuledata(t *testing.T) {
	valid := moduledata{
		PCLNTabAddr:  8,
		PCLNTabLen:   16,
		TypesAddr:    24,
		TypesLen:     16,
		TypelinkAddr: 40,
		TypelinkLen:  4,
	}
	require.True(t, validWasmModuledata(valid, 64, false))

	validTypeDescriptors := moduledata{
		PCLNTabAddr: 8,
		PCLNTabLen:  16,
		TypesAddr:   24,
		TypesLen:    32,
		TypeDescLen: 24,
	}
	require.True(t, validWasmModuledata(validTypeDescriptors, 64, true))
	require.False(t, validWasmModuledata(valid, 64, true))
	require.False(t, validWasmModuledata(validTypeDescriptors, 64, false))

	tests := []struct {
		name string
		md   moduledata
	}{
		{name: "empty candidate"},
		{name: "empty pclntab", md: moduledata{TypesLen: 1, TypelinkLen: 1}},
		{name: "empty types", md: moduledata{PCLNTabLen: 1, TypelinkLen: 1}},
		{name: "empty typelinks", md: moduledata{PCLNTabLen: 1, TypesLen: 1}},
		{name: "type descriptors outside types", md: moduledata{PCLNTabLen: 1, TypesLen: 1, TypeDescLen: 2}},
		{name: "pclntab outside memory", md: moduledata{PCLNTabAddr: 64, PCLNTabLen: 1, TypesLen: 1, TypelinkLen: 1}},
		{name: "typelink length overflow", md: moduledata{PCLNTabLen: 1, TypesLen: 1, TypelinkLen: ^uint64(0)/4 + 1}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.False(t, validWasmModuledata(test.md, 64, false))
		})
	}
}

func TestGo127ModuledataPointerOffsetsExcludeScalars(t *testing.T) {
	offsets32 := moduledata_1_27_32{}.pointerOffsets()
	require.NotContains(t, offsets32, 152)
	require.Contains(t, offsets32, 156)
	require.NotContains(t, offsets32, 160)
	require.NotContains(t, offsets32, 164)
	require.Contains(t, offsets32, 168)

	offsets64 := moduledata_1_27_64{}.pointerOffsets()
	require.NotContains(t, offsets64, 304)
	require.Contains(t, offsets64, 312)
	require.NotContains(t, offsets64, 320)
	require.NotContains(t, offsets64, 328)
	require.Contains(t, offsets64, 336)
}
