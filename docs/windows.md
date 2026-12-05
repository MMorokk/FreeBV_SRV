# Windows

1. Download `freebv-srv-…-windows-x86_64.zip` from
   [Releases](https://github.com/MMorokk/FreeBV_SRV/releases) and unzip it,
   for example to `C:\FreeBV-Server`.
2. Open PowerShell in that folder and run:

   ```powershell
   .\freebv-srv.exe --data-dir C:\FreeBV-Server\data
   ```

   Windows asks whether to allow network access: allow it for private
   networks (and public ones only if you need them).
3. Note the setup token and fingerprint it prints, then follow
   [first start](first-start.md).

## Start with Windows

Run this once in an administrator PowerShell to start the server at boot,
without anyone logged in:

```powershell
$a = New-ScheduledTaskAction -Execute "C:\FreeBV-Server\freebv-srv.exe" `
     -Argument "--data-dir C:\FreeBV-Server\data serve"
$t = New-ScheduledTaskTrigger -AtStartup
$p = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\LOCAL SERVICE" -LogonType ServiceAccount
Register-ScheduledTask -TaskName "FreeBV Server" -Action $a -Trigger $t -Principal $p
icacls C:\FreeBV-Server\data /grant "LOCAL SERVICE:(OI)(CI)M"
```

Get a new setup token later with
`C:\FreeBV-Server\freebv-srv.exe --data-dir C:\FreeBV-Server\data setup-token`.
