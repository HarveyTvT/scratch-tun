package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/harveytvt/scratch-tun/tun"
)

var deviceName string

func main() {
	flag.StringVar(&deviceName, "device", "enp6s0", "The name of the physical network device to forward packets to/from.")
	flag.Parse()

	t, err := tun.NewTunnel(deviceName)
	if err != nil {
		panic(err)
	}

	// 设置信号处理
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		<-sigChan
		log.Println("Received termination signal, shutting down...")
		t.Stop()
	}()

	err = t.Start()
	if err != nil {
		panic(err)
	}
}
