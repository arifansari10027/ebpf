package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

func main() {
	ifaceName := flag.String("iface", "eth0", "network interface to attach XDP")
	port := flag.Int("port", 4040, "TCP destination port to drop")
	objPath := flag.String("obj", "xdp_drop_tcp.o", "path to compiled eBPF object")
	flag.Parse()

	if *port < 0 || *port > 65535 {
		log.Fatalf("Invalid port: %d", *port)
	}

	iface, err := net.InterfaceByName(*ifaceName)
	if err != nil {
		log.Fatalf("Failed to find interface %s: %v", *ifaceName, err)
	}

	spec, err := ebpf.LoadCollectionSpec(*objPath)
	if err != nil {
		log.Fatalf("Failed to load eBPF object: %v", err)
	}

	var objs struct {
		XdpProg     *ebpf.Program `ebpf:"xdp_prog"`
		DropPortMap *ebpf.Map     `ebpf:"drop_port_map"`
	}

	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		log.Fatalf("Failed to load eBPF objects: %v", err)
	}
	defer objs.XdpProg.Close()
	defer objs.DropPortMap.Close()

	linkRef, err := link.AttachXDP(link.XDPOptions{
		Program:   objs.XdpProg,
		Interface: iface.Index,
	})
	if err != nil {
		log.Fatalf("Failed to attach XDP: %v", err)
	}
	defer linkRef.Close()

	key := uint32(0)
	val := uint32(*port)

	if err := objs.DropPortMap.Put(key, val); err != nil {
		log.Fatalf("Failed to update port map: %v", err)
	}

	fmt.Printf("XDP program attached to interface %s (index %d)\n", iface.Name, iface.Index)
	fmt.Printf("Dropping TCP packets to destination port: %d\n", val)
	fmt.Println("Press Ctrl+C to exit and detach the program")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig

	fmt.Println("Detaching XDP... exiting now.")
}
