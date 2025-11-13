package tun

import (
	"fmt"
	"log"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/songgao/water"
)

const (
	TunInterface = "tun0"
	BufferSize   = 1500
)

type Tunnel interface {
	Start() error
	Stop()
}

type tunnel struct {
	tunIf      *water.Interface
	pcapHandle *pcap.Handle
	stopChan   chan struct{}
}

func NewTunnel(forwardIf string) (Tunnel, error) {
	config := water.Config{
		DeviceType: water.TUN,
	}
	config.Name = TunInterface

	tunIf, err := water.New(config)
	if err != nil {
		return nil, err
	}

	handle, err := pcap.OpenLive(forwardIf, BufferSize, true, pcap.BlockForever)
	if err != nil {
		return nil, err
	}

	return &tunnel{
		tunIf:      tunIf,
		pcapHandle: handle,
		stopChan:   make(chan struct{}),
	}, nil
}

func (t *tunnel) Start() error {
	go t.listenTun()
	go t.listenPhysical()
	<-t.stopChan
	return nil
}

func (t *tunnel) Stop() {
	close(t.stopChan)
	if t.pcapHandle != nil {
		t.pcapHandle.Close()
	}

	if t.tunIf != nil {
		t.tunIf.Close()
	}
}

func (t *tunnel) listenTun() {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("Recovered from panic in listen: %v", r)
		}
	}()

	buffer := make([]byte, 1500)
	for {
		select {
		case <-t.stopChan:
			return
		default:
			n, err := t.tunIf.Read(buffer)
			if err != nil {
				log.Printf("Error reading from TUN interface: %v", err)
				continue
			}

			packet := buffer[:n]

			t.analyze(packet)
			if err = t.forwardToPhysical(packet); err != nil {
				log.Printf("Error forwarding packet: %v", err)
				continue
			}
		}
	}
}

func (t *tunnel) forwardToPhysical(packet []byte) error {
	err := t.pcapHandle.WritePacketData(packet)
	if err != nil {
		return fmt.Errorf("Error forwarding packet: %v", err)
	}

	return nil
}

func (t *tunnel) listenPhysical() {
	packetSource := gopacket.NewPacketSource(t.pcapHandle, t.pcapHandle.LinkType())
	for {
		select {
		case <-t.stopChan:
			return
		case packet := <-packetSource.Packets():
			if packet == nil {
				continue
			}

			if t.shouldForwardToTUN(packet) {
				if _, err := t.tunIf.Write(packet.Data()); err != nil {
					log.Printf("Error writing to TUN interface: %v", err)
				}
			}
		}
	}
}

func (t *tunnel) analyze(packet []byte) {
	fmt.Println("Packet data:", string(packet))
}

func (t *tunnel) shouldForwardToTUN(packet gopacket.Packet) bool {
	return packet.Layer(layers.LayerTypeIPv4) != nil
}
