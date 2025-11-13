package tun

import (
	"github.com/google/gopacket"
	_ "github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func TestPcap(deviceName string) {
	handle, err := pcap.OpenLive(deviceName, 65536, true, pcap.BlockForever)
	if err != nil {
		panic(err)
	}

	// err = handle.SetBPFFilter("tcp and port 80")
	// if err != nil {
	// 	panic(err)
	// }

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	for packet := range packetSource.Packets() {
		println(packet.String())
	}
}
