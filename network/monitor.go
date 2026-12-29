package network

import (
	"fmt"
	"sync"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/mdlayher/netlink"
)

type Monitor interface {
	Open() error
	Watch()
	Close()
	PacketChan() chan gopacket.Packet
}

type NFLogMonitor struct {
	group     uint16
	conn      *NetfilterConn
	ns        int
	closeOnce sync.Once
	C         chan gopacket.Packet
	S         chan byte
}

func NewNFLogMonitor(group uint16, ns int) Monitor {
	return &NFLogMonitor{
		group: group,
		ns:    ns,
		S:     make(chan byte, 1),
		C:     make(chan gopacket.Packet, 1),
	}
}

func (n *NFLogMonitor) PacketChan() chan gopacket.Packet {
	return n.C
}

func (n *NFLogMonitor) Open() error {
	var err error
	n.conn, err = BindNFLog(n.group, n.ns)
	if err != nil {
		return fmt.Errorf("failed to bind group %d: %v", n.group, err)
	}
	return nil
}

func (n *NFLogMonitor) Watch() {
	defer close(n.C)
	for {
		msgs, err := n.conn.Receive()
		if err != nil {
			select {
			case <-n.S:
				return
			default:
				continue
			}
		}

		for _, m := range msgs {
			if len(m.Data) < 4 {
				continue
			}

			attrs, err := netlink.UnmarshalAttributes(m.Data[4:])
			if err != nil {
				fmt.Printf("unmarshal failed %v\n", err)
				continue
			}
			var p gopacket.Packet
			for _, attr := range attrs {
				if attr.Type == NFULA_PAYLOAD {
					payload := attr.Data
					switch payload[0] >> 4 {
					case 6:
						p = gopacket.NewPacket(payload, layers.LayerTypeIPv6, gopacket.NoCopy)
					default:
						p = gopacket.NewPacket(payload, layers.LayerTypeIPv4, gopacket.NoCopy)
					}
					break
				}
			}
			if p != nil {
				select {
				case n.C <- p:
				case <-n.S:
					return
				}
			}
		}
	}
}

func (n *NFLogMonitor) Close() {
	n.closeOnce.Do(func() {
		close(n.S)
		if n.conn != nil {
			n.conn.Close()
		}
	})
}

type BPFMonitor struct {
	filter    string
	intf      string
	closeOnce sync.Once
	C         chan gopacket.Packet
	S         chan byte
	handle    *pcap.Handle
}

func NewBPFMonitor(intf, filter string) Monitor {
	return &BPFMonitor{
		filter: filter,
		intf:   intf,
		S:      make(chan byte, 1),
		C:      make(chan gopacket.Packet, 1),
	}
}

func (m *BPFMonitor) PacketChan() chan gopacket.Packet {
	return m.C
}

func (m *BPFMonitor) Open() error {
	inactive, err := pcap.NewInactiveHandle(m.intf)
	if err != nil {
		return fmt.Errorf("failed to open interface %s %w", m.intf, err)
	}
	defer inactive.CleanUp()

	if err := inactive.SetSnapLen(1600); err != nil {
		return fmt.Errorf("failed to set snaplen %w", err)
	}
	if err := inactive.SetTimeout(pcap.BlockForever); err != nil {
		return fmt.Errorf("failed to set timeout %w", err)
	}

	handle, err := inactive.Activate()
	if err != nil {
		return fmt.Errorf("failed to activate handle %w", err)
	}

	if err := handle.SetBPFFilter(m.filter); err != nil {
		handle.Close()
		return fmt.Errorf("failed to set bpf m.filter %s %w", m.filter, err)
	}

	m.handle = handle
	return nil
}

func (m *BPFMonitor) Watch() {
	defer close(m.C)
	packetSource := gopacket.NewPacketSource(m.handle, m.handle.LinkType())
	for {
		select {
		case packet, ok := <-packetSource.Packets():
			if !ok {
				return
			}
			select {
			case m.C <- packet:
			case <-m.S:
				return
			}
		case <-m.S:
			return
		}
	}
}

func (m *BPFMonitor) Close() {
	m.closeOnce.Do(func() {
		close(m.S)
		if m.handle != nil {
			m.handle.Close()
		}
	})
}
