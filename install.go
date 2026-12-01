package main

import (
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const agentLabel = "com.pingocchio.agent"

// installCmd copies the binary to ~/.pingocchio/bin and registers it to start
// at login (launchd on macOS, a systemd user unit on Linux). Extra arguments
// are passed through to `pingocchio run`.
func installCmd(args []string) {
	home, _ := os.UserHomeDir()
	binDir := filepath.Join(home, ".pingocchio", "bin")
	os.MkdirAll(binDir, 0o755)
	dst := filepath.Join(binDir, "pingocchio")
	self, err := os.Executable()
	if err != nil {
		log.Fatal(err)
	}
	if self, _ = filepath.EvalSymlinks(self); self != dst {
		if err := copyFile(self, dst); err != nil {
			log.Fatal(err)
		}
	}
	logPath := filepath.Join(home, ".pingocchio", "pingocchio.log")
	runArgs := append([]string{dst, "run"}, args...)

	switch runtime.GOOS {
	case "darwin":
		plist := filepath.Join(home, "Library", "LaunchAgents", agentLabel+".plist")
		var argXML strings.Builder
		for _, a := range runArgs {
			fmt.Fprintf(&argXML, "\t\t<string>%s</string>\n", xmlEscape(a))
		}
		content := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>%s</string>
	<key>ProgramArguments</key>
	<array>
%s	</array>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><true/>
	<key>ThrottleInterval</key><integer>30</integer>
	<key>StandardOutPath</key><string>%s</string>
	<key>StandardErrorPath</key><string>%s</string>
	<key>ProcessType</key><string>Background</string>
</dict>
</plist>
`, agentLabel, argXML.String(), xmlEscape(logPath), xmlEscape(logPath))
		os.MkdirAll(filepath.Dir(plist), 0o755)
		if err := os.WriteFile(plist, []byte(content), 0o644); err != nil {
			log.Fatal(err)
		}
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		exec.Command("launchctl", "bootout", domain+"/"+agentLabel).Run()
		if out, err := exec.Command("launchctl", "bootstrap", domain, plist).CombinedOutput(); err != nil {
			log.Fatalf("launchctl bootstrap: %v: %s", err, out)
		}
		fmt.Printf("Installed %s\nLaunch agent: %s (starts at login, restarts if it exits)\nLog: %s\nDashboard: http://127.0.0.1:8377\n", dst, plist, logPath)
		fmt.Println("macOS may ask whether pingocchio can find devices on your local network. Allow it so router DNS and router stats work.")
	case "linux":
		unit := filepath.Join(home, ".config", "systemd", "user", "pingocchio.service")
		os.MkdirAll(filepath.Dir(unit), 0o755)
		content := fmt.Sprintf("[Unit]\nDescription=pingocchio connection-quality collector\nAfter=network-online.target\n\n[Service]\nExecStart=%s\nRestart=always\nRestartSec=30\n\n[Install]\nWantedBy=default.target\n", strings.Join(runArgs, " "))
		if err := os.WriteFile(unit, []byte(content), 0o644); err != nil {
			log.Fatal(err)
		}
		for _, a := range [][]string{{"daemon-reload"}, {"enable", "--now", "pingocchio.service"}} {
			if out, err := exec.Command("systemctl", append([]string{"--user"}, a...)...).CombinedOutput(); err != nil {
				log.Fatalf("systemctl %v: %v: %s", a, err, out)
			}
		}
		fmt.Printf("Installed %s\nUnit: %s\nRun `loginctl enable-linger %s` to keep it running when you are logged out.\n", dst, unit, os.Getenv("USER"))
		fmt.Println("Unprivileged ping needs: sudo sysctl -w net.ipv4.ping_group_range='0 2147483647'")
	default:
		log.Fatalf("install is not supported on %s; run `pingocchio run` from your own service manager", runtime.GOOS)
	}
}

func uninstallCmd() {
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "darwin":
		plist := filepath.Join(home, "Library", "LaunchAgents", agentLabel+".plist")
		exec.Command("launchctl", "bootout", fmt.Sprintf("gui/%d/%s", os.Getuid(), agentLabel)).Run()
		os.Remove(plist)
		fmt.Println("Removed launch agent. Data is kept in ~/.pingocchio.")
	case "linux":
		exec.Command("systemctl", "--user", "disable", "--now", "pingocchio.service").Run()
		os.Remove(filepath.Join(home, ".config", "systemd", "user", "pingocchio.service"))
		fmt.Println("Removed systemd user unit. Data is kept in ~/.pingocchio.")
	}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	out.Close()
	return os.Rename(tmp, dst)
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}
