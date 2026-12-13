import { randomUUID } from 'node:crypto';
import { rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tunnelName, wireGuardConfig } from './index.mjs';
import { assertNoRouteCollisions, command, runCleanups, wireGuardControl } from './os.mjs';

const program = join(process.env.ProgramFiles ?? 'C:\\Program Files', 'WireGuard');
const wireguard = join(program, 'wireguard.exe');
const wg = join(program, 'wg.exe');
const systemRoot = process.env.SystemRoot ?? 'C:\\Windows';
const powershell = join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const service = 'WireGuardTunnel$' + tunnelName;
const firewallGroup = 'MineralVPN-' + tunnelName;
const dnsRule = 'MineralDNS-' + tunnelName;
const dpapiTimeout = 30_000;
export const windowsWireGuard = () => wireGuardControl(wg);

function ps(script, data = {}, timeout) {
  const program = [
    '$ErrorActionPreference = "Stop"',
    '[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)',
    '[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)',
    '$inputData = [Console]::In.ReadToEnd() | ConvertFrom-Json',
    script,
  ].join('\n');
  return command(powershell, ['-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(program, 'utf16le').toString('base64')], JSON.stringify(data), timeout).trim();
}

function secureTemporaryDirectory() {
  const path = join(process.env.ProgramData ?? 'C:\\ProgramData', 'MineralVPN-' + randomUUID());
  ps([
    '$acl = New-Object System.Security.AccessControl.DirectorySecurity',
    '$acl.SetAccessRuleProtection($true, $false)',
    'foreach ($sid in @("S-1-5-18", "S-1-5-32-544")) {',
    '  $identity = [System.Security.Principal.SecurityIdentifier]::new($sid)',
    '  $rights = [System.Security.AccessControl.FileSystemAccessRule]::new(',
    '    $identity, "FullControl", "ContainerInherit, ObjectInherit", "None", "Allow")',
    '  $acl.AddAccessRule($rights)',
    '}',
    '[IO.Directory]::CreateDirectory([string]$inputData.path, $acl) | Out-Null',
  ].join('\n'), { path });
  return path;
}

export function protectUserSecret(value) {
  return ps([
    'Add-Type -AssemblyName System.Security',
    '$data = [Text.Encoding]::UTF8.GetBytes([string]$inputData.value)',
    '$scope = [System.Security.Cryptography.DataProtectionScope]::CurrentUser',
    '$cipher = [System.Security.Cryptography.ProtectedData]::Protect($data, $null, $scope)',
    '[Convert]::ToBase64String($cipher)',
  ].join('\n'), { value: JSON.stringify(value) }, dpapiTimeout);
}

export function unprotectUserSecret(value) {
  return JSON.parse(ps([
    'Add-Type -AssemblyName System.Security',
    '$data = [Convert]::FromBase64String([string]$inputData.value)',
    '$scope = [System.Security.Cryptography.DataProtectionScope]::CurrentUser',
    '$plain = [System.Security.Cryptography.ProtectedData]::Unprotect($data, $null, $scope)',
    '[Text.Encoding]::UTF8.GetString($plain)',
  ].join('\n'), { value }, dpapiTimeout));
}

function preflight(policy) {
  const found = JSON.parse(ps([
    '$principal = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()',
    'if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {',
    '  throw "WireGuard service setup requires an elevated Administrator terminal"',
    '}',
    'if (Get-Service -Name $inputData.service -ErrorAction SilentlyContinue) {',
    '  throw "A tunnel service already exists with the MineralVPN name"',
    '}',
    'if (Get-NetIPInterface | Where-Object { $_.Forwarding -eq "Enabled" }) {',
    '  throw "An interface has IP forwarding enabled"',
    '}',
    '$policy = @(Get-NetFirewallProfile -PolicyStore ActiveStore)',
    'if ($policy.Count -ne 3 -or ($policy | Where-Object { $_.Enabled -ne "True" -or',
    '  $_.DefaultInboundAction -notin @("Block","NotConfigured") })) {',
    '  throw "All Defender Firewall profiles must enforce the default inbound block"',
    '}',
    '@{ ipv4 = @((Get-NetRoute -AddressFamily IPv4).DestinationPrefix);',
    '   ipv6 = @((Get-NetRoute -AddressFamily IPv6).DestinationPrefix) } | ConvertTo-Json -Compress',
  ].join('\n'), { service }));
  assertNoRouteCollisions(policy, found.ipv4, 4);
  assertNoRouteCollisions(policy, found.ipv6, 6);
}

function configureFirewall(policy, group) {
  ps([
    '$ips = @()',
    'for ($i = 0; $i -lt 20 -and $ips.Count -lt 2; $i++) {',
    '  $ips = @(Get-NetIPInterface -InterfaceAlias $inputData.alias -ErrorAction SilentlyContinue)',
    '  if ($ips.Count -lt 2) { Start-Sleep -Milliseconds 250 }',
    '}',
    'if ($ips.Count -lt 2) { throw "WireGuard did not create the expected IPv4/IPv6 interface" }',
    '$ips | Set-NetIPInterface -Forwarding Disabled -WeakHostReceive Disabled -WeakHostSend Disabled',
    'foreach ($rule in $inputData.rules) {',
    '  New-NetFirewallRule -DisplayName $inputData.group -Group $inputData.group -Direction Inbound',
    '    -Action Allow -InterfaceAlias $inputData.alias -LocalAddress $inputData.addresses',
    '    -RemoteAddress $rule.addresses -Protocol $rule.protocol -LocalPort $rule.port | Out-Null',
    '}',
    'if ($inputData.ping4.Count -gt 0) {',
    '  New-NetFirewallRule -DisplayName $inputData.group -Group $inputData.group -Direction Inbound',
    '    -Action Allow -InterfaceAlias $inputData.alias -LocalAddress $inputData.addresses[0]',
    '    -RemoteAddress $inputData.ping4 -Protocol ICMPv4 -IcmpType 8 | Out-Null',
    '}',
    'if ($inputData.ping6.Count -gt 0) {',
    '  New-NetFirewallRule -DisplayName $inputData.group -Group $inputData.group -Direction Inbound',
    '    -Action Allow -InterfaceAlias $inputData.alias -LocalAddress $inputData.addresses[1]',
    '    -RemoteAddress $inputData.ping6 -Protocol ICMPv6 -IcmpType 128 | Out-Null',
    '}',
  ].join('\n').replaceAll('\n    -', '`\n    -'), {
    alias: tunnelName,
    group,
    addresses: [policy.local.ipv4, policy.local.ipv6],
    rules: policy.inbound.filter((rule) => rule.nodeIds.length).map((rule) => ({
      protocol: rule.protocol,
      port: rule.port,
      addresses: policy.peers.filter((peer) => rule.nodeIds.includes(peer.nodeId))
        .flatMap((peer) => [peer.ipv4, peer.ipv6]),
    })),
    ping4: policy.allowPing ? policy.peers.map((peer) => peer.ipv4) : [],
    ping6: policy.allowPing ? policy.peers.map((peer) => peer.ipv6) : [],
  });
}

export async function startWindows(policy, startDNS) {
  preflight(policy);
  const temporary = secureTemporaryDirectory();
  const config = join(temporary, tunnelName + '.conf');
  const group = firewallGroup + '-' + randomUUID();
  const cleanup = [];
  try {
    writeFileSync(config, wireGuardConfig(policy, 'win32'), { flag: 'wx' });
    cleanup.push(() => {
      const owned = ps([
        '$found = Get-CimInstance Win32_Service | Where-Object Name -eq $inputData.service',
        '$found -and $found.PathName.Contains($inputData.config)',
      ].join('\n'), { service, config });
      if (owned === 'True') command(wireguard, ['/uninstalltunnelservice', tunnelName]);
    });
    command(wireguard, ['/installtunnelservice', config]);
    ps('Set-Service -Name $inputData.service -StartupType Disabled', { service });
    cleanup.push(() => ps(
      'Get-NetFirewallRule -Group $inputData.group -ErrorAction SilentlyContinue | Remove-NetFirewallRule',
      { group },
    ));
    configureFirewall(policy, group);
    if (policy.dns?.system === true) {
      const close = await startDNS('127.0.0.1', 53);
      cleanup.unshift(close);
      const ruleName = ps([
        '$existing = @(Get-DnsClientNrptPolicy -Effective | ForEach-Object Namespace)',
        'if ($existing | Where-Object { $_ -match "(^|\.)(mineral|pexte)$" }) {',
        '  throw "An existing NRPT namespace overlaps MineralDNS"',
        '}',
        '(Add-DnsClientNrptRule -Namespace ".mineral", ".pexte" -NameServers "127.0.0.1"',
        '  -DisplayName $inputData.name -PassThru).Name',
      ].join('\n').replace('\n  -DisplayName', '`\n  -DisplayName'), { name: dnsRule });
      cleanup.unshift(() => ps(
        'Remove-DnsClientNrptRule -Name $inputData.name -Force',
        { name: ruleName },
      ));
    }
    return () => runCleanups(cleanup);
  } catch (error) {
    try {
      await runCleanups(cleanup);
    } catch (cleanupError) {
      throw new AggregateError([error, cleanupError], 'Windows tunnel setup and cleanup failed');
    }
    throw error;
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
}

export function windowsStatus() {
  const active = ps([
    '$service = Get-Service -Name $inputData.service -ErrorAction SilentlyContinue',
    '$service -and $service.Status -eq "Running"',
  ].join('\n'), { service });
  if (active !== 'True') return { active: false };
  const endpoints = command(wg, ['show', tunnelName, 'endpoints']).trim();
  const handshakes = command(wg, ['show', tunnelName, 'latest-handshakes']).trim();
  const transfer = command(wg, ['show', tunnelName, 'transfer']).trim();
  return { active: true, interface: tunnelName, endpoints, handshakes, transfer };
}
