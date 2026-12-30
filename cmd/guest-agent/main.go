//go:build linux && (amd64 || arm64)

package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/shapehost/shapebox/internal/androidruntime"
	"github.com/shapehost/shapebox/internal/guestdesktopbridge"
	"github.com/shapehost/shapebox/internal/guestfilestreambridge"
	"github.com/shapehost/shapebox/internal/guestpreviewbridge"
	"github.com/shapehost/shapebox/internal/guestprotocol"
)

func main() {
	// This fixed read-only command accepts no paths, flags or unit names.
	if len(os.Args) == 2 && os.Args[1] == "--android-startup-observation" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		raw, err := androidruntime.ObserveStartup(ctx)
		if err != nil {
			os.Exit(1)
		}
		if n, err := os.Stdout.Write(raw); err != nil || n != len(raw) {
			os.Exit(1)
		}
		return
	}

	port := flag.Uint("port", 1024, "guest vsock control port")
	androidDesktop := flag.Bool("android-desktop", false, "run the fixed native Android viewer and input service")
	androidStartup := flag.Bool("android-startup", false, "start or validate the fixed pinned Android guest container")
	androidProfile := flag.String("android-profile", "", "enable typed Android observation using a trusted image profile")
	networkRebind := flag.Bool("firecracker-network-rebind", false, "enable typed rebind only on a qualified static eth0 image")
	shutdown := flag.Bool("firecracker-shutdown", false, "enable bounded shutdown for a qualified systemd guest")
	desktop := flag.Bool("desktop", false, "run the fixed supervised guest desktop service")
	fileStream := flag.Bool("file-stream", false, "run the fixed guest file streaming service")
	preview := flag.Bool("preview", false, "run explicitly declared private preview service")
	previewPorts := flag.String("preview-ports", "", "explicit ascending comma-separated preview ports")
	flag.Parse()
	if *androidDesktop {
		if *androidStartup || *androidProfile != "" || *shutdown || *networkRebind || *desktop || *fileStream || *preview || *previewPorts != "" || *port != 1024 || flag.NArg() != 0 {
			fmt.Fprintln(os.Stderr, "incompatible Android desktop options")
			os.Exit(2)
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if guestdesktopbridge.RunAndroid(ctx) != nil {
			fmt.Fprintln(os.Stderr, "Android desktop unavailable")
			os.Exit(1)
		}
		return
	}
	if *androidStartup {
		if *androidProfile != "" || *shutdown || *networkRebind || *desktop || *fileStream || *preview || *previewPorts != "" || *port != 1024 || flag.NArg() != 0 {
			fmt.Fprintln(os.Stderr, "incompatible Android startup options")
			os.Exit(2)
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := androidruntime.Run(ctx); err != nil {
			fmt.Fprintln(os.Stderr, androidruntime.StartupFailureMessage(err))
			os.Exit(1)
		}
		return
	}

	if *androidProfile != "" && (!*shutdown || *networkRebind || *desktop || *preview || *fileStream) {
		fmt.Fprintln(os.Stderr, "incompatible Android observation options")
		os.Exit(2)
	}
	if *networkRebind && !*shutdown {
		fmt.Fprintln(os.Stderr, "network rebind requires qualified Firecracker shutdown mode")
		os.Exit(2)
	}
	if *preview || *previewPorts != "" {
		ports, err := guestpreviewbridge.ParsePorts(*previewPorts)
		if !*preview || err != nil || *desktop || *fileStream || *shutdown || *networkRebind || *port != 1024 || flag.NArg() != 0 {
			fmt.Fprintln(os.Stderr, "incompatible preview options")
			os.Exit(2)
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if guestpreviewbridge.Run(ctx, ports) != nil {
			fmt.Fprintln(os.Stderr, "guest preview unavailable")
			os.Exit(1)
		}
		return
	}

	if *fileStream {
		if *desktop || *shutdown || *networkRebind || *port != 1024 {
			fmt.Fprintln(os.Stderr, "incompatible file streaming options")
			os.Exit(2)
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := guestfilestreambridge.Run(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "guest file streaming unavailable")
			os.Exit(1)
		}
		return
	}
	if *desktop {
		if *networkRebind {
			fmt.Fprintln(os.Stderr, "incompatible desktop options")
			os.Exit(2)
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := guestdesktopbridge.RunSupervised(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "desktop service unavailable")
			os.Exit(1)
		}
		return
	}
	if *port == 0 || uint64(*port) >= uint64(^uint32(0)) {
		fmt.Fprintln(os.Stderr, "invalid port")
		os.Exit(2)
	}
	listener, err := guestprotocol.ListenVSock(uint32(*port))
	if err != nil {
		fmt.Fprintln(os.Stderr, "vsock listen:", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	serve := guestprotocol.Serve
	if *shutdown {
		serve = guestprotocol.ServeWithFirecrackerShutdown
	}
	if *networkRebind {
		serve = guestprotocol.ServeWithFirecrackerNetworkRebind
	}
	if *androidProfile != "" {
		serve = func(ctx context.Context, listener net.Listener) error {
			return guestprotocol.ServeWithAndroidReadiness(ctx, listener, *androidProfile)
		}
	}
	if err := serve(ctx, listener); err != nil {
		fmt.Fprintln(os.Stderr, "guest service:", err)
		os.Exit(1)
	}
}
