package fieldagent

import "testing"

func TestChooseProbeBinding(t *testing.T) {
	physical := []probeAdapter{{index: 1, up: true, physical: true}, {index: 2, up: true, physical: true}}
	tun := probeAdapter{index: 9, up: true, tun: true}
	t.Run("tun split defaults picks lowest metric physical", func(t *testing.T) {
		a := append(append([]probeAdapter{}, physical...), tun)
		r := []probeRoute{{index: 9, family: 4, prefix: 1}, {index: 9, family: 4, prefix: 1}, {index: 1, family: 4, prefix: 0, metric: 20, gateway: true}, {index: 2, family: 4, prefix: 0, metric: 5, gateway: true}}
		vpn, b, ok := chooseProbeBinding(a, r)
		if !ok || vpn != "tun" || b == nil || b.v4 != 2 {
			t.Fatalf("got vpn=%q binding=%+v ok=%v", vpn, b, ok)
		}
	})
	t.Run("tun absent", func(t *testing.T) {
		vpn, b, ok := chooseProbeBinding(physical, []probeRoute{{index: 1, family: 4, prefix: 0, gateway: true}})
		if !ok || vpn != "none" || b != nil {
			t.Fatalf("got vpn=%q binding=%+v ok=%v", vpn, b, ok)
		}
	})
	t.Run("no physical default route", func(t *testing.T) {
		vpn, b, ok := chooseProbeBinding([]probeAdapter{physical[0], tun}, []probeRoute{{index: 9, family: 4, prefix: 0}, {index: 9, family: 4, prefix: 1}})
		if ok || vpn != "tun" || b != nil {
			t.Fatalf("got vpn=%q binding=%+v ok=%v", vpn, b, ok)
		}
	})
}

func TestClassifyAdapter(t *testing.T) {
	for _, c := range []struct {
		name          string
		ifType        uint32
		hardware      bool
		desc          string
		tun, physical bool
	}{
		{"wintun", 53, false, "sing-tun Tunnel", true, false},
		{"tap", 6, false, "TAP-Windows Adapter V9", true, false},
		{"ethernet", 6, true, "Realtek PCIe GbE", false, true},
		{"wifi", 71, true, "Intel Wi-Fi 6", false, true},
		{"hyper-v", 6, false, "Hyper-V Virtual Ethernet Adapter", false, false},
		{"loopback", 24, false, "Software Loopback", false, false},
	} {
		tun, physical := classifyAdapter(c.ifType, c.hardware, c.desc)
		if tun != c.tun || physical != c.physical {
			t.Errorf("%s: tun=%v physical=%v", c.name, tun, physical)
		}
	}
}
