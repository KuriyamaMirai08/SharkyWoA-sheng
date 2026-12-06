# FixWcn7850PciePm.ps1 - Hard-disable WCN7850 PCIe ASPM, D3Cold, Directed Power Transition,
# NDIS Idle Power Down, WoWLAN D3, driver-internal S0Idle/S0D3Cold/SoC retention, and fix
# 36-bit High-RAM DMA + high-throughput 0x0000014B ("target assert") / silent-reset stability
# on Xiaomi Pad 6S Pro (SM8550 sheng, 8/12/16/24 GiB RAM) while keeping Wi-Fi 7 (802.11be) enabled.
#
# Root causes addressed (verified by qcwlanhmt8380.sys ARM64 disassembly & live 12 GiB hardware soak):
#   1. Windows has no qcom_pcie RC driver to coordinate SM8550 PARF/QMP PHY L1SS/D3Cold/FLR exit.
#      Windows pci.sys reads ASPMOptIn/ASPMOptOut/D3ColdSupported/RecoveryDisabled under
#      Device Parameters\e5b3b5ac-9725-4f78-963f-03dfb1d828c7 (pci.inf GUID subkey), NOT under
#      Device Parameters\ or Device Parameters\PCI\. Also set PCIEPolicy=1 so pci_L1ss_arbit
#      never re-enables ASPM/L1SS after firmware download, and set DC Wireless Power Saving=0.
#   2. qcwlanhmt8380.sys defaults to DmaAddressWidth = 35 (max PA 0x7_FFFF_FFFF = 32 GiB) for
#      coherent buffer allocation, whereas SM8550 sheng has only ~426 MiB of usable RAM below
#      4 GiB and maps 6/10/14 GiB of system RAM at 0x8_8000_0000..0xE_0000_0000 (bit 35 set =
#      36-bit) behind an identity-mapped coherent SMMU CB. Raising DmaAddressWidth to 36
#      (matching Linux mainline ath12k ATH12K_PCI_DMA_MASK=36) plus NumOfMapRegisters=64 and
#      RxBufferBudget=4096 unlocks native high-RAM coherent DMA and maximizes RX ring headroom.
#   3. In qcwlanhmt8380.sys WifiDeviceGoNoGo() (0x140033b44), RecoveryPolicy=1 short-circuits
#      directly into KeBugCheckEx(0x14B, "target assert") (verified against real user 0x14B
#      minidumps: OlTargetFailureWorkItemRoutine -> WifiDeviceGoNoGo -> KeBugCheckEx), whereas
#      RecoveryPolicy=2 invokes NetDeviceRequestReset (uncoordinated PCIe FLR/PLDR). Setting
#      RecoveryPolicy=4 (WdfDeviceSetFailed(WdfDeviceFailedAttemptRestart)) performs clean
#      software PnP restart without forced 0x14B BSOD or PCIe FLR (live-verified on 12 GiB sheng).
#   4. Disabling hardware RSC/LSO v2 offloads reduces large-buffer coalescing pressure under
#      sustained multi-stream transfers while keeping Wi-Fi 7 (StaWirelessMode='0',
#      802.11a/b/g/n/ac/ax/be) enabled.
param([switch]$AsSystem)

$ErrorActionPreference = 'Continue'
$logPath = 'C:\Users\Public\wcn7850_pm_fix.log'

function Log([string]$msg) {
    Write-Output $msg
    Add-Content -Path $logPath -Value $msg -ErrorAction SilentlyContinue
}

if (-not $AsSystem) {
    Set-Content -Path $logPath -Value "=== FixWcn7850PciePm ($(Get-Date -Format 's')) ===" -ErrorAction SilentlyContinue
    # Disable Windows PCIe Link State Power Management (ASPM) on AC + DC
    & powercfg /setacvalueindex SCHEME_CURRENT SUB_PCIEXPRESS EE12F906-D277-404B-B6DA-E5FA1A576DF5 0 | Out-Null
    & powercfg /setdcvalueindex SCHEME_CURRENT SUB_PCIEXPRESS EE12F906-D277-404B-B6DA-E5FA1A576DF5 0 | Out-Null
    # Set Wireless Adapter Power Saving Mode to Maximum Performance (0) on AC + DC
    & powercfg /setacvalueindex SCHEME_CURRENT 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1 12bbebe6-58d6-4636-95bb-3217ef867c1a 0 | Out-Null
    & powercfg /setdcvalueindex SCHEME_CURRENT 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1 12bbebe6-58d6-4636-95bb-3217ef867c1a 0 | Out-Null
    & powercfg /setactive SCHEME_CURRENT | Out-Null
    Log '[OK] powercfg SUB_PCIEXPRESS ASPM=0 & Wireless PowerSaving=0 (AC+DC)'

    # Self-elevate to NT AUTHORITY\SYSTEM via triggerless Scheduled Task with AllowStartIfOnBatteries
    # so HKLM\SYSTEM\...\Enum\PCI is writable on both AC and battery without /ST past-time failures
    $who = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    if ($who -notlike '*SYSTEM*') {
        $self = $MyInvocation.MyCommand.Path
        $taskName = 'WinShengFixWcnPm'
        $delegatedOk = $false
        try {
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
            $psExe     = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
            $action    = New-ScheduledTaskAction -Execute $psExe -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$self`" -AsSystem"
            $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
            $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
            Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -Force -ErrorAction Stop | Out-Null
            Start-ScheduledTask -TaskName $taskName -ErrorAction Stop

            for ($i = 0; $i -lt 30; $i++) {
                Start-Sleep -Milliseconds 500
                $t = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
                if (-not $t -or $t.State -ne 'Running') { break }
            }
            Start-Sleep -Milliseconds 300
            $info = Get-ScheduledTaskInfo -TaskName $taskName -ErrorAction SilentlyContinue
            if ($info -and $info.LastRunTime -gt [datetime]'2000-01-01' -and $info.LastTaskResult -eq 0) {
                $delegatedOk = $true
                Log ("[OK] Delegated PCI Enum + NIC Class registry hardening to SYSTEM task (LastTaskResult=0)")
            } else {
                $code = if ($info) { $info.LastTaskResult } else { 'unknown' }
                Log ("[WARN] SYSTEM task did not confirm success (LastTaskResult=$code); attempting direct registry writes")
            }
        } catch {
            Log ("[WARN] Register/Start-ScheduledTask failed ($($_.Exception.Message)); attempting direct registry writes")
        } finally {
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
        }
        if ($delegatedOk) {
            Log '[INFO] Reboot Windows for updated WCN7850 DMA & power settings to take effect.'
            exit 0
        }
    }
}

# 1. Disable PCIe ASPM, D3Cold, PCIe Recovery/FLR, and WDF Directed Power Transition on all WCN7850 PCI instances
$pciBase = 'HKLM:\SYSTEM\CurrentControlSet\Enum\PCI'
$pciGuid = 'e5b3b5ac-9725-4f78-963f-03dfb1d828c7'  # GUID_PCI_DEVICE_PARAMETERS (pci.inf / machine.inf)
$wcnDevs = Get-ChildItem $pciBase -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'VEN_17CB&DEV_1107*' }
foreach ($dev in $wcnDevs) {
    foreach ($inst in (Get-ChildItem $dev.PSPath -ErrorAction SilentlyContinue)) {
        $dp = Join-Path $inst.PSPath 'Device Parameters'
        if (-not (Test-Path $dp)) { New-Item -Path $dp -Force | Out-Null }

        # Real pci.sys GUID subkey written by qcwlanhmt8380.inf -> pci.inf (PciASPMOptIn.HW / PciD3ColdSupported.HW)
        $dpGuid = Join-Path $dp $pciGuid
        if (-not (Test-Path $dpGuid)) { New-Item -Path $dpGuid -Force | Out-Null }
        New-ItemProperty -Path $dpGuid -Name 'ASPMOptIn'        -PropertyType DWord -Value 0 -Force | Out-Null
        New-ItemProperty -Path $dpGuid -Name 'ASPMOptOut'       -PropertyType DWord -Value 1 -Force | Out-Null
        New-ItemProperty -Path $dpGuid -Name 'D3ColdSupported'  -PropertyType DWord -Value 0 -Force | Out-Null
        New-ItemProperty -Path $dpGuid -Name 'RecoveryDisabled' -PropertyType DWord -Value 1 -Force | Out-Null

        # Keep legacy fallback keys clean as well
        New-ItemProperty -Path $dp -Name 'D3ColdSupported' -PropertyType DWord -Value 0 -Force | Out-Null
        $dpPci = Join-Path $dp 'PCI'
        if (-not (Test-Path $dpPci)) { New-Item -Path $dpPci -Force | Out-Null }
        New-ItemProperty -Path $dpPci -Name 'ASPMOptIn' -PropertyType DWord -Value 0 -Force | Out-Null

        $dpWdf = Join-Path $dp 'WDF'
        if (-not (Test-Path $dpWdf)) { New-Item -Path $dpWdf -Force | Out-Null }
        New-ItemProperty -Path $dpWdf -Name 'WdfDirectedPowerTransitionEnable' -PropertyType DWord -Value 0 -Force | Out-Null

        Log ("[OK] PCI Enum hardened: {0}\{1} (GUID: ASPMOptIn=0 ASPMOptOut=1 D3Cold=0 RecoveryDisabled=1; WDF DirectedPwr=0)" -f $dev.PSChildName, $inst.PSChildName)
    }
}

# 2. Harden qcwlan NIC class keys:
#    - Unlock 36-bit DMA (DmaAddressWidth=36) for SM8550 High RAM (0x8_8000_0000..0xE_0000_0000)
#      + max NumOfMapRegisters (64) + max RxBufferBudget (4096)
#    - Fix RecoveryPolicy=4 (WdfDeviceFailedAttemptRestart: avoids both RecoveryPolicy=1 instant
#      0x14B BSOD and RecoveryPolicy=2 uncoordinated PCIe FLR)
#    - Disable OS & driver-internal PCIe/ASPM/S0Idle/S0D3Cold/SoC-retention power states
#    - Disable RSC/LSO v2 offloads, keep *RSS=0 (Qualcomm INF default), keep Wi-Fi 7 (11be) enabled
$netClass = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
foreach ($sub in (Get-ChildItem $netClass -ErrorAction SilentlyContinue)) {
    if ($sub.PSChildName -notmatch '^\d{4}$') { continue }
    $props = Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue
    $isQc = ($props.MatchingDeviceId -like '*ven_17cb*dev_1107*') -or ($props.DriverDesc -like '*FastConnect*7800*') -or ($props.ComponentId -like '*ven_17cb*dev_1107*')
    if (-not $isQc) {
        $ndi = Get-ItemProperty (Join-Path $sub.PSPath 'Ndi') -ErrorAction SilentlyContinue
        if ($ndi -and $ndi.Service -eq 'qcwlan') { $isQc = $true }
    }
    if ($isQc) {
        # OS-level power & wake hardening
        New-ItemProperty -Path $sub.PSPath -Name '*IdleRestriction'          -PropertyType String -Value '1'    -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name '*WakeOnMagicPacket'        -PropertyType String -Value '0'    -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name '*WakeOnPattern'            -PropertyType String -Value '0'    -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name 'PnPCapabilities'           -PropertyType DWord  -Value 24     -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name 'wowEnable'                 -PropertyType DWord  -Value 0      -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name 'RecoveryPolicy'            -PropertyType DWord  -Value 4      -Force | Out-Null

        # Driver-internal PCIe / S0Idle / S0D3Cold / SoC-retention hardening
        New-ItemProperty -Path $sub.PSPath -Name 'PCIEPolicy'                -PropertyType DWord  -Value 1      -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name 'ASPMValue'                 -PropertyType DWord  -Value 0      -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name 'DisableL1ssDuringDownload' -PropertyType DWord  -Value 1      -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name 'S0D3ColdEnable'            -PropertyType DWord  -Value 0      -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name 'S0IdleEnable'              -PropertyType DWord  -Value 0      -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name 'IdlePowerSave'             -PropertyType DWord  -Value 0      -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name 'ProtocolPowerSave'         -PropertyType DWord  -Value 0      -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name 'LowPowerListenEnable'      -PropertyType DWord  -Value 0      -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name 'D3TimingOpEnable'          -PropertyType DWord  -Value 0      -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name 'SlpmEventEnable'           -PropertyType DWord  -Value 0      -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name 'DisableSocRetention'       -PropertyType DWord  -Value 1      -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name 'qdssTraceEnable'           -PropertyType DWord  -Value 0      -Force | Out-Null

        # 36-bit High-RAM DMA & RX ring headroom (SM8550 Bank 1: 0x8_8000_0000..0xE_0000_0000)
        New-ItemProperty -Path $sub.PSPath -Name 'DmaAddressWidth'           -PropertyType DWord  -Value 36     -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name 'NumOfMapRegisters'         -PropertyType DWord  -Value 64     -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name 'RxBufferBudget'            -PropertyType DWord  -Value 4096   -Force | Out-Null

        # Offload & wireless mode stability (RSC/LSO v2 off, keep Qualcomm INF default *RSS=0, keep Wi-Fi 7 11be enabled)
        New-ItemProperty -Path $sub.PSPath -Name 'enableRscOffload'          -PropertyType DWord  -Value 0      -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name '*RscIPv4'                  -PropertyType String -Value '0'    -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name '*RscIPv6'                  -PropertyType String -Value '0'    -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name '*LsoV2IPv4'                -PropertyType String -Value '0'    -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name '*LsoV2IPv6'                -PropertyType String -Value '0'    -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name '*RSS'                      -PropertyType String -Value '0'    -Force | Out-Null
        New-ItemProperty -Path $sub.PSPath -Name 'StaWirelessMode'           -PropertyType String -Value '0'    -Force | Out-Null
        # Clear any v1.1.10-pre MloSupportLinkNum=1 override so Wi-Fi 7 MLO uses driver default (2)
        Remove-ItemProperty -Path $sub.PSPath -Name 'MloSupportLinkNum' -ErrorAction SilentlyContinue

        Log ("[OK] NIC Class hardened: {0} ({1}: DMA=36b MapReg=64 RxBudget=4096 PCIEPolicy=1 RecoveryPolicy=4 S0Idle=0 S0D3Cold=0 NoRet=1 RSC=0 LSO=0 RSS=0 Mode=0/11be)" -f $sub.PSChildName, $props.DriverDesc)
    }
}

# 3. Disable NDIS WoWLAN / SelectiveSuspend via NetAdapterPowerManagement
try {
    $nics = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -like '*FastConnect*7800*' }
    foreach ($nic in $nics) {
        Set-NetAdapterPowerManagement -Name $nic.Name -SelectiveSuspend Disabled -WakeOnMagicPacket Disabled -WakeOnPattern Disabled -NoRestart -ErrorAction SilentlyContinue
        Log ("[OK] NetAdapterPowerManagement hardened: {0} (SelectiveSuspend=Disabled WoWLAN=Disabled)" -f $nic.Name)
    }
} catch {
    Log ("[WARN] NetAdapterPowerManagement skipped: $($_.Exception.Message)")
}

# Sync copy into C:\WinSheng\FixWcn7850PciePm.ps1 if invoked from an extracted release folder
$selfPath = $MyInvocation.MyCommand.Path
$installedPath = 'C:\WinSheng\FixWcn7850PciePm.ps1'
if ($selfPath -and (Test-Path 'C:\WinSheng') -and ($selfPath -ne $installedPath)) {
    Copy-Item -Path $selfPath -Destination $installedPath -Force -ErrorAction SilentlyContinue
}

Log '=== FixWcn7850PciePm DONE ==='
