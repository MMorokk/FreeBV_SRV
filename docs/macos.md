# macOS

```sh
tar xzf freebv-srv-*-macos-arm64.tar.gz
cd freebv-srv-*-macos-arm64
xattr -d com.apple.quarantine freebv-srv   # the build is not notarized
./freebv-srv --data-dir ~/FreeBV-Server
```

## Start at login (launchd)

Save as `~/Library/LaunchAgents/org.freebv.server.plist`, replacing
`/Users/you` with your home folder:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>org.freebv.server</string>
  <key>ProgramArguments</key><array>
    <string>/usr/local/bin/freebv-srv</string>
    <string>--data-dir</string><string>/Users/you/FreeBV-Server</string>
    <string>serve</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/Users/you/FreeBV-Server/server.log</string>
</dict></plist>
```

```sh
sudo cp freebv-srv /usr/local/bin/
launchctl load ~/Library/LaunchAgents/org.freebv.server.plist
```
