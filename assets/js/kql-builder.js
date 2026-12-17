(() => {
  const $ = (id) => document.getElementById(id);
  const codeEl = $("kb-code-preview");
  if (!codeEl) return;

  const CHILD_PROFILES = {
    shells: [
      "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe",
      "certutil.exe", "bitsadmin.exe", "rundll32.exe", "mshta.exe",
      "regsvr32.exe", "cscript.exe", "wscript.exe",
      "sh", "bash", "dash", "curl", "wget", "nc", "ncat"
    ],
    webshell: [
      "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe",
      "net1.exe", "nltest.exe", "certutil.exe", "bitsadmin.exe",
      "rundll32.exe", "mshta.exe", "csc.exe", "msbuild.exe", "curl.exe",
      "sh", "bash", "dash", "curl", "wget", "nc", "ncat", "python", "python3"
    ],
    archive: [
      "cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe",
      "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe",
      "msiexec.exe", "certutil.exe", "bitsadmin.exe", "installutil.exe", "sh", "bash"
    ]
  };

  const PRESETS = {
    openssl: {
      label: "OpenSSL",
      lookback: "30d",
      cves: "",
      software: "openssl, libssl, libcrypto, boringssl, libressl",
      binaries: "openssl.exe, openssl",
      libs: "libcrypto, libssl, ssleay32, libeay32",
      folder: "openssl",
      childProfile: "shells",
      children: CHILD_PROFILES.shells.join(", "),
      alertKw: "OpenSSL",
      alertTitles: "Suspicious OpenSSL execution, Possible cryptographic library abuse, Potential human-operated malicious activity",
      ports: "",
      exclude: "",
      src: { cves: false, inv: true, dll: true, proc: true, net: true, alerts: true }
    },
    apache: {
      label: "Apache-Tomcat",
      lookback: "30d",
      cves: "CVE-2024-38474, CVE-2023-45648",
      software: "apache, http_server, httpd, tomcat, activemq, ofbiz",
      binaries: "httpd.exe, httpd, apache2, tomcat9.exe, tomcat10.exe, tomcat11.exe",
      libs: "libhttpd, libapr, mod_proxy, mod_ssl, tcnative",
      folder: "tomcat",
      childProfile: "webshell",
      children: CHILD_PROFILES.webshell.join(", "),
      alertKw: "Apache",
      alertTitles: "Possible web shell installation, Potential human-operated malicious activity",
      ports: "",
      exclude: "",
      src: { cves: true, inv: true, dll: true, proc: true, net: true, alerts: true }
    },
    fortinet: {
      label: "Fortinet",
      lookback: "30d",
      cves: "CVE-2026-142383",
      software: "forticlient, fortinet, fortiems, fortissl, fortiweb",
      binaries: "forticlient.exe, fortitray.exe, fortisslvpndaemon.exe, fcems.exe, fortivpn",
      libs: "forti",
      folder: "fortinet",
      childProfile: "shells",
      children: CHILD_PROFILES.shells.join(", "),
      alertKw: "Fortinet",
      alertTitles: "Potential human-operated malicious activity",
      ports: "",
      exclude: "",
      src: { cves: true, inv: true, dll: false, proc: true, net: true, alerts: true }
    },
    cisco: {
      label: "Cisco-ASA-VPN",
      lookback: "30d",
      cves: "CVE-2026-131524",
      software: "anyconnect, cisco_secure_client, cisco, umbrella, webex",
      binaries: "vpnagent.exe, vpnui.exe, csc_vpnagent.exe, csc_ui.exe, vpncli.exe, vpnagentd",
      libs: "vpnapi, csc_",
      folder: "cisco",
      childProfile: "shells",
      children: CHILD_PROFILES.shells.join(", "),
      alertKw: "Cisco",
      alertTitles: "Potential human-operated malicious activity",
      ports: "",
      exclude: "",
      src: { cves: true, inv: true, dll: false, proc: true, net: true, alerts: true }
    },
    ivanti: {
      label: "Ivanti",
      lookback: "30d",
      cves: "",
      software: "ivanti, pulse_secure, landesk, connect_secure, endpoint_manager, mobileiron",
      binaries: "pulse.exe, dsaccessservice.exe, pulsesecureservice.exe, ldinv32.exe, softmon.exe, policysync.exe, vulscan.exe",
      libs: "pulse, ivanti",
      folder: "ivanti",
      childProfile: "shells",
      children: CHILD_PROFILES.shells.join(", "),
      alertKw: "Ivanti",
      alertTitles: "Potential human-operated malicious activity",
      ports: "",
      exclude: "",
      src: { cves: false, inv: true, dll: false, proc: true, net: true, alerts: true }
    },
    vmware: {
      label: "VMware-Tools",
      lookback: "30d",
      cves: "CVE-2023-20867",
      software: "vmware_tools, vmware_workstation, vmware_horizon, vmware_vcenter, vmware_aria",
      binaries: "vmtoolsd.exe, vmtoolsd, vmware-vmx.exe, vmware.exe, vmacthlp.exe",
      libs: "vmtools",
      folder: "vmware",
      childProfile: "shells",
      children: CHILD_PROFILES.shells.join(", "),
      alertKw: "VMware",
      alertTitles: "Potential human-operated malicious activity",
      ports: "",
      exclude: "",
      src: { cves: true, inv: true, dll: false, proc: true, net: false, alerts: true }
    },
    iis: {
      label: "Microsoft-IIS-Exchange",
      lookback: "30d",
      cves: "CVE-2026-142748, CVE-2026-105519",
      software: "iis, internet_information_services, exchange_server, sharepoint, asp.net",
      binaries: "w3wp.exe, inetinfo.exe, umworkerprocess.exe, edgetransport.exe",
      libs: "",
      folder: "inetpub",
      childProfile: "webshell",
      children: CHILD_PROFILES.webshell.join(", "),
      alertKw: "Web shell",
      alertTitles: "Possible web shell installation, Suspicious IIS worker process behavior, Suspected Exchange Server exploitation",
      ports: "",
      exclude: "",
      src: { cves: true, inv: true, dll: false, proc: true, net: true, alerts: true }
    },
    java: {
      label: "Java-Log4j",
      lookback: "30d",
      cves: "CVE-2021-44228",
      software: "java, jdk, jre, openjdk, corretto, temurin, log4j, tomcat",
      binaries: "java.exe, javaw.exe, javaws.exe, java",
      libs: "jvm.dll, libjvm.so, jli.dll, log4j",
      folder: "log4j",
      childProfile: "webshell",
      children: CHILD_PROFILES.webshell.join(", "),
      alertKw: "Log4j",
      alertTitles: "Possible Log4j exploitation, Suspicious Java process execution, Potential human-operated malicious activity",
      ports: "389, 636, 1099, 1389, 4444",
      exclude: "",
      src: { cves: true, inv: true, dll: true, proc: true, net: true, alerts: true }
    },
    sevenzip: {
      label: "7-Zip",
      lookback: "30d",
      cves: "CVE-2025-0411, CVE-2024-11477",
      software: "7-zip, 7zip, igor_pavlov",
      binaries: "7z.exe, 7zg.exe, 7zfm.exe, 7za.exe, 7zz, 7z",
      libs: "7z.dll, 7za.dll, 7zxa.dll",
      folder: "7-Zip",
      childProfile: "archive",
      children: CHILD_PROFILES.archive.join(", "),
      alertKw: "7-Zip",
      alertTitles: "Suspicious archive extraction, Suspicious process launched from archive",
      ports: "",
      exclude: "",
      src: { cves: true, inv: true, dll: true, proc: true, net: false, alerts: true }
    },
    rmm: {
      label: "Shadow-RMM",
      lookback: "30d",
      cves: "CVE-2024-1709",
      software: "screenconnect, connectwise, n-able, simplehelp, anydesk, teamviewer, splashtop, atera, rustdesk, meshcentral",
      binaries: "screenconnect.clientservice.exe, anydesk.exe, teamviewer.exe, splashtop.exe, ateraagent.exe, meshagent.exe, rustdesk.exe",
      libs: "",
      folder: "",
      childProfile: "shells",
      children: CHILD_PROFILES.shells.join(", "),
      alertKw: "Remote monitoring",
      alertTitles: "Potential human-operated malicious activity",
      ports: "",
      exclude: "",
      src: { cves: true, inv: true, dll: false, proc: true, net: true, alerts: true }
    },
    custom: {
      label: "CustomTarget",
      lookback: "30d",
      cves: "CVE-2026-XXXXX",
      software: "target_software",
      binaries: "target.exe, target",
      libs: "libtarget.dll",
      folder: "",
      childProfile: "shells",
      children: CHILD_PROFILES.shells.join(", "),
      alertKw: "CustomTarget",
      alertTitles: "Potential human-operated malicious activity",
      ports: "",
      exclude: "",
      src: { cves: true, inv: true, dll: true, proc: true, net: true, alerts: true }
    }
  };

  let state = {
    platform: "xdr",
    outmode: "device"
  };

  const splitList = (val) =>
    String(val || "")
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);

  const escapeKqlStr = (s) => String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"');

  const formatDynamic = (arr, indent = "    ") => {
    if (arr.length === 0) return "dynamic([])";
    const quoted = arr.map((s) => `"${escapeKqlStr(s)}"`);
    if (quoted.join(", ").length <= 58) {
      return `dynamic([${quoted.join(", ")}])`;
    }
    const rows = [];
    for (let i = 0; i < quoted.length; i += 4) {
      rows.push(`${indent}${quoted.slice(i, i + 4).join(", ")}`);
    }
    return `dynamic([\n${rows.join(",\n")}\n])`;
  };

  const formatIntDynamic = (arr) => {
    const nums = arr.map((n) => parseInt(n, 10)).filter((n) => !Number.isNaN(n) && n > 0 && n <= 65535);
    return nums.length > 0 ? `dynamic([${nums.join(", ")}])` : "";
  };

  const getConfig = () => ({
    label: ($("kb-label").value || "TargetSoftware").trim(),
    lookback: $("kb-lookback").value || "30d",
    platform: state.platform,
    outmode: state.outmode,
    cves: splitList($("kb-cves").value),
    software: splitList($("kb-software").value),
    binaries: splitList($("kb-binaries").value),
    libs: splitList($("kb-libs").value),
    folder: ($("kb-folder").value || "").trim(),
    children: splitList($("kb-children").value),
    alertKw: ($("kb-alert-kw").value || "").trim(),
    alertTitles: splitList($("kb-alert-titles").value),
    ports: splitList($("kb-ports").value),
    exclude: splitList($("kb-exclude").value),
    src: {
      cves: $("kb-src-cves").checked,
      inv: $("kb-src-inv").checked,
      dll: $("kb-src-dll").checked,
      proc: $("kb-src-proc").checked,
      net: $("kb-src-net").checked,
      alerts: $("kb-src-alerts").checked,
      iocs: $("kb-src-iocs").checked
    },
    iocs: {
      ips: splitList($("kb-ioc-ips").value),
      domains: splitList($("kb-ioc-domains").value),
      hashes: splitList($("kb-ioc-hashes").value)
    },
    opt: {
      exposedOnly: $("kb-opt-exposed-only").checked,
      activeOnly: $("kb-opt-active-only").checked,
      legacy: $("kb-opt-legacy").checked,
      waves: $("kb-opt-waves").checked,
      actions: $("kb-opt-actions").checked
    }
  });

  const buildKql = (cfg) => {
    const tsCol = cfg.platform === "sentinel" ? "TimeGenerated" : "Timestamp";
    const safeName = cfg.label.replace(/[^A-Za-z0-9_-]+/g, "-") || "CustomTarget";
    const lbl = escapeKqlStr(cfg.label);
    const portsDyn = formatIntDynamic(cfg.ports);
    const hasPorts = cfg.src.net && portsDyn.length > 0;

    const sources = [];
    if (cfg.src.cves && cfg.cves.length > 0) sources.push("DeviceTvmSoftwareVulnerabilities");
    if (cfg.src.inv && cfg.software.length > 0) sources.push("DeviceTvmSoftwareInventory");
    if (cfg.src.dll && (cfg.libs.length > 0 || cfg.folder)) sources.push("DeviceImageLoadEvents");
    if (cfg.src.proc && cfg.binaries.length > 0) sources.push("DeviceProcessEvents");
    if (cfg.src.net && cfg.binaries.length > 0) sources.push("DeviceNetworkEvents");
    if (cfg.src.alerts && (cfg.alertKw || cfg.alertTitles.length > 0)) {
      sources.push("AlertInfo", "AlertEvidence");
    }
    const hasIocNet = cfg.src.iocs && (cfg.iocs.ips.length > 0 || cfg.iocs.domains.length > 0);
    const hasIocHash = cfg.src.iocs && cfg.iocs.hashes.length > 0;
    const hasIocLeg = hasIocNet || hasIocHash;
    if (hasIocNet && !sources.includes("DeviceNetworkEvents")) sources.push("DeviceNetworkEvents");
    if (hasIocHash) {
      sources.push("DeviceFileEvents");
      if (!sources.includes("DeviceProcessEvents")) sources.push("DeviceProcessEvents");
    }
    sources.push("DeviceInfo");

    const lines = [];
    lines.push(`// Name: ${safeName}-Exposure-and-Activity-Report`);
    lines.push(`// Purpose: Per-device exposure, runtime activity, and triage priority report for ${cfg.label}.`);
    lines.push(`// Sources: ${sources.join(", ")}.`);
    lines.push(`// Platform: ${cfg.platform === "sentinel" ? "Microsoft Sentinel (TimeGenerated)" : "Microsoft Defender XDR Advanced Hunting (Timestamp)"} | Lookback: ${cfg.lookback}`);
    lines.push(`// Generated by secnotes KQL Query Builder`);
    lines.push(`// *************************************************************************`);
    lines.push(`let Lookback = ${cfg.lookback};`);

    if (cfg.src.cves && cfg.cves.length > 0) {
      lines.push(`let TargetCveIds = ${formatDynamic(cfg.cves)};`);
    }
    if (cfg.src.inv && cfg.software.length > 0) {
      lines.push(`let TargetSoftwareNames = ${formatDynamic(cfg.software)};`);
    }
    if ((cfg.src.proc || cfg.src.net) && cfg.binaries.length > 0) {
      lines.push(`let TargetBinaries = ${formatDynamic(cfg.binaries)};`);
    }
    if (cfg.src.dll && cfg.libs.length > 0) {
      lines.push(`let LibraryNamePatterns = ${formatDynamic(cfg.libs)};`);
    }
    if (cfg.src.proc && cfg.children.length > 0) {
      lines.push(`let SuspiciousChildren = ${formatDynamic(cfg.children)};`);
    }
    if (cfg.src.alerts && cfg.alertTitles.length > 0) {
      lines.push(`let AlertTitles = ${formatDynamic(cfg.alertTitles)};`);
    }
    if (hasPorts) {
      lines.push(`let HighRiskPorts = ${portsDyn};`);
    }
    if (cfg.exclude.length > 0) {
      lines.push(`let ExcludedBinaries = ${formatDynamic(cfg.exclude)};`);
    }
    if (cfg.src.iocs && cfg.iocs.ips.length > 0) {
      lines.push(`let KnownIocIPs = ${formatDynamic(cfg.iocs.ips)};`);
    }
    if (cfg.src.iocs && cfg.iocs.domains.length > 0) {
      lines.push(`let KnownIocDomains = ${formatDynamic(cfg.iocs.domains)};`);
    }
    if (cfg.src.iocs && cfg.iocs.hashes.length > 0) {
      lines.push(`let KnownIocHashes = ${formatDynamic(cfg.iocs.hashes)};`);
    }

    const legs = [];

    if (cfg.src.cves && cfg.cves.length > 0) {
      legs.push([
        `    DeviceTvmSoftwareVulnerabilities`,
        `    | where CveId in~ (TargetCveIds)`,
        `    | project EventTime = datetime(null), DeviceId, DeviceName,`,
        `              Kind = "TVM vulnerable CVE",`,
        `              Value = strcat(CveId, " (", SoftwareName, " ", SoftwareVersion, ")"),`,
        `              Detail = strcat("Severity: ", VulnerabilitySeverityLevel,`,
        `                              " | Fix: ", RecommendedSecurityUpdate)`
      ].join("\n"));
    }

    if (cfg.src.inv && cfg.software.length > 0) {
      legs.push([
        `    DeviceTvmSoftwareInventory`,
        `    | where SoftwareName has_any (TargetSoftwareNames)`,
        `    | project EventTime = datetime(null), DeviceId, DeviceName,`,
        `              Kind = "Installed software",`,
        `              Value = strcat(SoftwareName, " ", SoftwareVersion),`,
        `              Detail = strcat("Vendor: ", SoftwareVendor, " | OS: ", OSPlatform)`
      ].join("\n"));
    }

    if (cfg.src.dll && (cfg.libs.length > 0 || cfg.folder)) {
      const conds = [];
      if (cfg.libs.length > 0) conds.push(`FileName has_any (LibraryNamePatterns)`);
      if (cfg.folder) conds.push(`FolderPath contains "${escapeKqlStr(cfg.folder)}"`);
      const dllLeg = [
        `    DeviceImageLoadEvents`,
        `    | where ${tsCol} > ago(Lookback)`,
        `    | where ${conds.join("\n        or ")}`
      ];
      if (cfg.exclude.length > 0) {
        dllLeg.push(`    | where not(InitiatingProcessFileName in~ (ExcludedBinaries))`);
      }
      dllLeg.push(
        `    | project EventTime = ${tsCol}, DeviceId, DeviceName,`,
        `              Kind = "Target library loaded",`,
        `              Value = FileName,`,
        `              Detail = strcat("Path: ", FolderPath,`,
        `                              " | HostProc: ", InitiatingProcessFileName,`,
        `                              " | Cmd: ", InitiatingProcessCommandLine)`
      );
      legs.push(dllLeg.join("\n"));
    }

    if (cfg.src.proc && cfg.binaries.length > 0) {
      const procLeg = [
        `    DeviceProcessEvents`,
        `    | where ${tsCol} > ago(Lookback)`
      ];
      if (cfg.exclude.length > 0) {
        procLeg.push(`    | where not(FileName in~ (ExcludedBinaries))`);
      }
      procLeg.push(`    | extend IsTargetProc = FileName in~ (TargetBinaries)`);
      if (cfg.children.length > 0) {
        procLeg.push(
          `    | extend IsSuspiciousChild =`,
          `        InitiatingProcessFileName in~ (TargetBinaries)`,
          `        and FileName in~ (SuspiciousChildren)`,
          `    | where IsTargetProc or IsSuspiciousChild`,
          `    | project EventTime = ${tsCol}, DeviceId, DeviceName,`,
          `              Kind = iff(IsSuspiciousChild, "Suspicious child process", "Target process observed"),`
        );
      } else {
        procLeg.push(
          `    | where IsTargetProc`,
          `    | project EventTime = ${tsCol}, DeviceId, DeviceName,`,
          `              Kind = "Target process observed",`
        );
      }
      procLeg.push(
        `              Value = FileName,`,
        `              Detail = strcat("Folder: ", FolderPath,`,
        `                              " | Parent: ", InitiatingProcessFileName,`,
        `                              " | Account: ", AccountName,`,
        `                              " | Cmd: ", ProcessCommandLine)`
      );
      legs.push(procLeg.join("\n"));
    }

    if (cfg.src.alerts && (cfg.alertKw || cfg.alertTitles.length > 0)) {
      const aConds = [];
      if (cfg.alertTitles.length > 0) aConds.push(`Title in~ (AlertTitles)`);
      if (cfg.alertKw) aConds.push(`Title contains "${escapeKqlStr(cfg.alertKw)}"`);
      legs.push([
        `    AlertInfo`,
        `    | where ${tsCol} > ago(Lookback)`,
        `    | where ${aConds.join("\n        or ")}`,
        `    | project AlertId, AlertTime = ${tsCol}, Title, Severity`,
        `    | join kind=inner (`,
        `        AlertEvidence`,
        `        | where ${tsCol} > ago(Lookback)`,
        `        | where isnotempty(DeviceId)`,
        `        | summarize by AlertId, DeviceId`,
        `    ) on AlertId`,
        `    | project EventTime = AlertTime, DeviceId, DeviceName = "",`,
        `              Kind = "Related Defender alert",`,
        `              Value = Title,`,
        `              Detail = strcat("Alert: ", AlertId, " | Severity: ", Severity)`
      ].join("\n"));
    }

    if (cfg.src.net && cfg.binaries.length > 0) {
      const netLeg = [
        `    DeviceNetworkEvents`,
        `    | where ${tsCol} > ago(Lookback)`,
        `    | where InitiatingProcessFileName in~ (TargetBinaries)`,
        `    | where ActionType == "ConnectionSuccess"`,
        `    | where RemoteIPType == "Public"`
      ];
      if (cfg.exclude.length > 0) {
        netLeg.push(`    | where not(InitiatingProcessFileName in~ (ExcludedBinaries))`);
      }
      if (hasPorts) {
        netLeg.push(
          `    | extend IsHighRiskPort = RemotePort in (HighRiskPorts)`,
          `    | project EventTime = ${tsCol}, DeviceId, DeviceName,`,
          `              Kind = iff(IsHighRiskPort, "High-risk public connection", "Public network connection"),`
        );
      } else {
        netLeg.push(
          `    | project EventTime = ${tsCol}, DeviceId, DeviceName,`,
          `              Kind = "Public network connection",`
        );
      }
      netLeg.push(
        `              Value = strcat(RemoteIP, ":", tostring(RemotePort)),`,
        `              Detail = strcat("Remote: ", RemoteIP, ":", tostring(RemotePort), " | URL: ", RemoteUrl)`
      );
      legs.push(netLeg.join("\n"));
    }

    if (hasIocNet) {
      const iocNetConds = [];
      if (cfg.iocs.ips.length > 0) iocNetConds.push(`RemoteIP in (KnownIocIPs)`);
      if (cfg.iocs.domains.length > 0) iocNetConds.push(`RemoteUrl has_any (KnownIocDomains)`);
      legs.push([
        `    DeviceNetworkEvents`,
        `    | where ${tsCol} > ago(Lookback)`,
        `    | where ${iocNetConds.join("\n        or ")}`,
        `    | project EventTime = ${tsCol}, DeviceId, DeviceName,`,
        `              Kind = "Known CVE IOC hit",`,
        `              Value = strcat(RemoteIP, iff(isnotempty(RemoteUrl), strcat(" (", RemoteUrl, ")"), "")),`,
        `              Detail = strcat("Network IOC | Proc: ", InitiatingProcessFileName,`,
        `                              " | Remote: ", RemoteIP, ":", tostring(RemotePort),`,
        `                              " | URL: ", RemoteUrl)`
      ].join("\n"));
    }

    if (hasIocHash) {
      legs.push([
        `    DeviceFileEvents`,
        `    | where ${tsCol} > ago(Lookback)`,
        `    | where SHA256 in~ (KnownIocHashes) or SHA1 in~ (KnownIocHashes) or MD5 in~ (KnownIocHashes)`,
        `    | project EventTime = ${tsCol}, DeviceId, DeviceName,`,
        `              Kind = "Known CVE IOC hit",`,
        `              Value = coalesce(SHA256, SHA1, MD5),`,
        `              Detail = strcat("File Hash IOC | File: ", FolderPath, "\\\\", FileName,`,
        `                              " | Action: ", ActionType,`,
        `                              " | InitProc: ", InitiatingProcessFileName)`
      ].join("\n"));
      legs.push([
        `    DeviceProcessEvents`,
        `    | where ${tsCol} > ago(Lookback)`,
        `    | where SHA256 in~ (KnownIocHashes) or SHA1 in~ (KnownIocHashes) or MD5 in~ (KnownIocHashes)`,
        `    | project EventTime = ${tsCol}, DeviceId, DeviceName,`,
        `              Kind = "Known CVE IOC hit",`,
        `              Value = coalesce(SHA256, SHA1, MD5),`,
        `              Detail = strcat("Process Hash IOC | File: ", FileName,`,
        `                              " | Account: ", AccountName,`,
        `                              " | Cmd: ", ProcessCommandLine)`
      ].join("\n"));
    }

    if (legs.length === 0) {
      return {
        kql: `// Enable at least one telemetry table and enter match criteria on the left\n// to generate your Defender XDR / Sentinel KQL report.`,
        tables: 0,
        priorities: []
      };
    }

    if (legs.length === 1) {
      lines.push(legs[0].replace(/^    /gm, ""));
    } else {
      lines.push(`union`);
      lines.push(legs.map((l) => `(\n${l}\n)`).join(",\n"));
    }

    const hasCveLeg = cfg.src.cves && cfg.cves.length > 0;
    const hasInvLeg = cfg.src.inv && cfg.software.length > 0;
    const hasDllLeg = cfg.src.dll && (cfg.libs.length > 0 || Boolean(cfg.folder));
    const hasProcLeg = cfg.src.proc && cfg.binaries.length > 0;
    const hasChildLeg = hasProcLeg && cfg.children.length > 0;
    const hasAlertLeg = cfg.src.alerts && (Boolean(cfg.alertKw) || cfg.alertTitles.length > 0);
    const hasNetLeg = cfg.src.net && cfg.binaries.length > 0;

    lines.push(`| where isnotempty(DeviceId)`);
    const sumCols = [`    ObservedName = take_any(DeviceName)`];
    if (hasCveLeg) {
      sumCols.push(`    MatchedCves = make_set_if(Value, Kind == "TVM vulnerable CVE", 15)`);
      sumCols.push(`    TvmCveCount = countif(Kind == "TVM vulnerable CVE")`);
    }
    if (hasInvLeg) {
      sumCols.push(`    InstalledVersions = make_set_if(Value, Kind == "Installed software", 15)`);
      sumCols.push(`    InstalledDetails = make_set_if(Detail, Kind == "Installed software", 15)`);
    }
    if (hasDllLeg) {
      sumCols.push(`    LoadedLibraries = make_set_if(Value, Kind == "Target library loaded", 15)`);
      sumCols.push(`    LibraryLoadEvents = countif(Kind == "Target library loaded")`);
    }
    if (hasProcLeg) {
      sumCols.push(`    ProcessExecEvents = countif(Kind == "Target process observed")`);
    }
    if (hasChildLeg) {
      sumCols.push(`    SuspiciousChildEvents = countif(Kind == "Suspicious child process")`);
    }
    if (hasAlertLeg) {
      sumCols.push(`    RelatedAlertEvents = countif(Kind == "Related Defender alert")`);
    }
    if (hasIocLeg) {
      sumCols.push(`    MatchedIocs = make_set_if(Value, Kind == "Known CVE IOC hit", 20)`);
      sumCols.push(`    KnownIocHits = countif(Kind == "Known CVE IOC hit")`);
    }
    if (hasPorts) {
      sumCols.push(`    HighRiskNetEvents = countif(Kind == "High-risk public connection")`);
      sumCols.push(`    PublicConnectionEvents = countif(Kind in ("Public network connection", "High-risk public connection"))`);
    } else if (hasNetLeg) {
      sumCols.push(`    PublicConnectionEvents = countif(Kind == "Public network connection")`);
    }
    sumCols.push(`    ObservedContexts = make_set_if(Detail, Kind in ("Target library loaded", "Target process observed"), 10)`);
    sumCols.push(`    LastActivity = max(EventTime)`);
    sumCols.push(`    ActivityExamples = make_set_if(strcat(tostring(EventTime), " | ", Kind, " | ", Detail), Kind !in ("Installed software", "Target library loaded", "Target process observed"), 20)`);

    lines.push(`| summarize`);
    lines.push(sumCols.join(",\n"));
    lines.push(`  by DeviceId`);

    lines.push(`| join kind=leftouter (`);
    lines.push(`    DeviceInfo`);
    lines.push(`    | where ${tsCol} > ago(Lookback)`);
    lines.push(`    | summarize arg_max(${tsCol}, *) by DeviceId`);
    lines.push(`    | project DeviceId, InventoryName = DeviceName, OSPlatform,`);
    lines.push(`              DeviceCategory, IsInternetFacing, ExposureLevel,`);
    lines.push(`              OnboardingStatus, DeviceInfoTime = ${tsCol}`);
    lines.push(`) on DeviceId`);
    lines.push(`| extend DeviceName = coalesce(InventoryName, ObservedName, DeviceId)`);

    const isVulnExpr = hasCveLeg ? "TvmCveCount > 0" : "false";
    const isInstParts = [];
    if (hasInvLeg) isInstParts.push("array_length(InstalledVersions) > 0");
    if (hasCveLeg) isInstParts.push("IsVulnerableCve");
    const isInstExpr = isInstParts.length > 0 ? isInstParts.join(" or ") : "false";

    const isActParts = [];
    if (hasDllLeg) isActParts.push("LibraryLoadEvents > 0");
    if (hasProcLeg) isActParts.push("ProcessExecEvents > 0");
    if (hasNetLeg) isActParts.push("PublicConnectionEvents > 0");
    const isActExpr = isActParts.length > 0 ? isActParts.join(" or ") : "false";

    const p1Parts = [];
    if (hasIocLeg) p1Parts.push("KnownIocHits > 0");
    if (hasAlertLeg) p1Parts.push("RelatedAlertEvents > 0");
    if (hasChildLeg) p1Parts.push("SuspiciousChildEvents > 0");
    if (hasPorts) p1Parts.push("HighRiskNetEvents > 0");

    if (hasCveLeg) lines.push(`| extend IsVulnerableCve = ${isVulnExpr}`);
    lines.push(`| extend IsInstalled = ${isInstExpr}`);
    if (hasDllLeg) lines.push(`| extend IsLibraryLoaded = LibraryLoadEvents > 0`);
    if (hasProcLeg) lines.push(`| extend IsProcExecuting = ProcessExecEvents > 0`);
    lines.push(`| extend IsActive = ${isActExpr}`);
    lines.push(`| extend InternetFacing = case(`);
    lines.push(`    isnull(IsInternetFacing), "Unknown",`);
    lines.push(`    IsInternetFacing == true, "Yes",`);
    lines.push(`    "No (Defender assessment)"`);
    lines.push(`)`);

    if (cfg.opt.legacy) {
      lines.push(`| extend LegacyOS = OSPlatform in~ (`);
      lines.push(`    "WindowsServer2012", "WindowsServer2012R2",`);
      lines.push(`    "WindowsServer2008", "WindowsServer2008R2"`);
      lines.push(`)`);
    }

    if (cfg.opt.exposedOnly) {
      lines.push(`| where IsInternetFacing == true`);
    }
    if (cfg.opt.activeOnly) {
      const actFilter = [...p1Parts];
      if (hasCveLeg) actFilter.push("IsVulnerableCve");
      actFilter.push("IsActive");
      lines.push(`| where ${actFilter.join(" or ")}`);
    }

    const priorityCases = [];
    const priorityBadges = [];
    if (p1Parts.length > 0) {
      priorityCases.push(`    ${p1Parts.join(" or ")},\n        "1 - Investigate immediately${hasIocLeg ? " (Known IOC / alert / child shell)" : ""}"`);
      priorityBadges.push({ level: "P1", text: `Investigate immediately (${hasIocLeg ? "Known IOC hit / " : ""}alerts / child shells)`, cls: "badge-danger" });
    }
    const activeOrVuln = hasCveLeg ? "(IsVulnerableCve or IsActive)" : "IsActive";
    priorityCases.push(`    ${activeOrVuln} and IsInternetFacing == true,\n        "2 - High priority: active/vulnerable ${lbl} on internet-facing host"`);
    priorityBadges.push({ level: "P2", text: `Active/vulnerable ${cfg.label} on internet-facing host`, cls: "badge-danger" });

    priorityCases.push(`    ${activeOrVuln} and ExposureLevel =~ "High",\n        "3 - Elevated: active/vulnerable ${lbl}, high exposure"`);
    priorityBadges.push({ level: "P3", text: "High Defender exposure device", cls: "badge-warn" });

    if (hasDllLeg && hasInvLeg) {
      priorityCases.push(`    IsActive and not(IsInstalled),\n        "4 - Review: uninventoried/embedded ${lbl} active"`);
      priorityBadges.push({ level: "P4", text: "Uninventoried / bundled library active", cls: "badge-warn" });
    }
    if (hasCveLeg || hasProcLeg) {
      const p5Cond = [hasCveLeg ? "IsVulnerableCve" : "", hasProcLeg ? "IsProcExecuting" : ""].filter(Boolean).join(" or ");
      priorityCases.push(`    ${p5Cond},\n        "5 - Review: confirmed CVE or ${lbl} execution"`);
      priorityBadges.push({ level: "P5", text: "Confirmed CVE or active process execution", cls: "badge-cyan" });
    }
    if (hasInvLeg) {
      priorityCases.push(`    IsInstalled and IsInternetFacing == true,\n        "6 - Audit/harden: installed on internet-facing host"`);
      priorityCases.push(`    IsInstalled,\n        "7 - Inventory/lifecycle review"`);
      priorityBadges.push({ level: "P6–7", text: "Installed (internet-facing vs internal)", cls: "badge-muted" });
    }
    priorityCases.push(`    "8 - Review observed ${lbl} activity"`);

    lines.push(`| extend TriagePriority = case(`);
    lines.push(priorityCases.join(",\n"));
    lines.push(`)`);

    if (cfg.opt.waves) {
      lines.push(`| extend PatchWave = case(`);
      lines.push(`    not(IsInstalled) and not(IsActive), "Investigate only",`);
      lines.push(`    IsInternetFacing == true and (${hasCveLeg ? "IsVulnerableCve or " : ""}IsActive or IsInstalled), "Wave 1",`);
      lines.push(`    ExposureLevel =~ "High"${hasCveLeg ? " or IsVulnerableCve" : ""}, "Wave 2",`);
      lines.push(`    IsActive, "Wave 3",`);
      lines.push(`    "Wave 4"`);
      lines.push(`)`);
    }

    if (cfg.opt.actions && cfg.outmode === "device") {
      const actionClauses = [];
      if (hasIocLeg) {
        actionClauses.push(`    iff(KnownIocHits > 0,\n        dynamic(["URGENT: Confirmed known CVE IOC hit (IP/Domain/Hash) observed; isolate host and review MatchedIocs & ActivityExamples immediately"]),\n        dynamic([]))`);
      }
      if (p1Parts.length > 0) {
        actionClauses.push(`    iff(${p1Parts.join(" or ")},\n        dynamic(["Investigate alerts, suspicious child processes, or high-risk connections in ActivityExamples immediately"]),\n        dynamic([]))`);
      }
      if (hasCveLeg) {
        actionClauses.push(`    iff(IsVulnerableCve,\n        dynamic(["Confirmed vulnerable CVE in Defender TVM; prioritize vendor security patch and verify remediation"]),\n        dynamic([]))`);
      }
      if (hasDllLeg && hasInvLeg) {
        actionClauses.push(`    iff(IsLibraryLoaded and not(IsInstalled),\n        dynamic(["Libraries loaded without TVM inventory entry; inspect ObservedContexts to identify bundled/embedded apps"]),\n        dynamic([]))`);
      }
      if (hasNetLeg) {
        actionClauses.push(`    iff(PublicConnectionEvents > 0,\n        dynamic(["Validate public outbound connections from ${lbl} binaries in ActivityExamples"]),\n        dynamic([]))`);
      }
      if (cfg.opt.legacy) {
        actionClauses.push(`    iff(LegacyOS,\n        dynamic(["Legacy OS detected: verify support/ESU status and isolate or migrate workload"]),\n        dynamic([]))`);
      }
      if (actionClauses.length > 0) {
        lines.push(`| extend RecommendedActions = strcat_array(array_concat(`);
        lines.push(actionClauses.join(",\n"));
        lines.push(`), "; ")`);
      }
    }

    if (cfg.outmode === "summary") {
      const groupBy = cfg.opt.waves ? "TriagePriority, PatchWave" : "TriagePriority";
      lines.push(`| summarize`);
      lines.push(`    Devices = dcount(DeviceId),`);
      lines.push(`    InternetFacingHosts = dcountif(DeviceId, IsInternetFacing == true),`);
      if (cfg.opt.legacy) lines.push(`    LegacyOsHosts = dcountif(DeviceId, LegacyOS == true),`);
      lines.push(`    SampleDevices = make_set(DeviceName, 10)`);
      lines.push(`  by ${groupBy}`);
      lines.push(`| order by TriagePriority asc${cfg.opt.waves ? ", PatchWave asc" : ""}, Devices desc`);
    } else {
      const proj = [
        "TriagePriority",
        cfg.opt.waves ? "PatchWave" : "",
        "DeviceName", "DeviceId", "OSPlatform", "DeviceCategory",
        "InternetFacing", "ExposureLevel", "OnboardingStatus",
        hasCveLeg ? "IsVulnerableCve" : "",
        hasCveLeg ? "MatchedCves" : "",
        hasIocLeg ? "KnownIocHits" : "",
        hasIocLeg ? "MatchedIocs" : "",
        "IsInstalled",
        hasDllLeg ? "IsLibraryLoaded" : "",
        hasProcLeg ? "IsProcExecuting" : "",
        hasInvLeg ? "InstalledVersions" : "",
        hasDllLeg ? "LoadedLibraries" : "",
        cfg.opt.legacy ? "LegacyOS" : "",
        cfg.opt.actions ? "RecommendedActions" : "",
        hasDllLeg ? "LibraryLoadEvents" : "",
        hasProcLeg ? "ProcessExecEvents" : "",
        hasChildLeg ? "SuspiciousChildEvents" : "",
        hasAlertLeg ? "RelatedAlertEvents" : "",
        hasNetLeg ? "PublicConnectionEvents" : "",
        "LastActivity", "DeviceInfoTime", "ObservedContexts", "ActivityExamples"
      ].filter(Boolean);

      lines.push(`| project ${proj.join(", ")}`);
      lines.push(`| order by TriagePriority asc${cfg.opt.waves ? ", PatchWave asc" : ""}, LastActivity desc`);
    }

    return {
      kql: lines.join("\n"),
      tables: sources.length,
      priorities: priorityBadges,
      filename: `${safeName}-Exposure-and-Activity-Report.kql`
    };
  };

  // Lightweight KQL syntax highlighter
  const highlightKql = (code) => {
    const esc = (s) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
    return code.split("\n").map((line) => {
      if (/^\s*\/\//.test(line)) {
        return `<span class="hl-cmt">${esc(line)}</span>`;
      }
      // Tokenize strings separately so keywords inside strings aren't highlighted
      const parts = line.split(/("(?:[^"\\]|\\.)*")/g);
      return parts.map((part, idx) => {
        if (idx % 2 === 1) {
          return `<span class="hl-str">${esc(part)}</span>`;
        }
        let html = esc(part);
        html = html.replace(/\b(DeviceTvmSoftwareVulnerabilities|DeviceTvmSoftwareInventory|DeviceImageLoadEvents|DeviceProcessEvents|DeviceNetworkEvents|DeviceFileEvents|AlertInfo|AlertEvidence|DeviceInfo)\b/g, '<span class="hl-tbl">$1</span>');
        html = html.replace(/\b(let|union|where|project|extend|summarize|join|by|on|order|asc|desc|case|iff|dynamic|and|or|not|in~|in|has_any|contains|strcat|strcat_array|array_concat|array_length|make_set_if|make_set|countif|dcount|dcountif|arg_max|take_any|coalesce|isnull|isnotempty|tostring|datetime|ago|max)\b/g, '<span class="hl-kw">$1</span>');
        html = html.replace(/\b(\d+[dh]?|true|false|null)\b/g, '<span class="hl-num">$1</span>');
        return html;
      }).join("");
    }).join("\n");
  };

  let lastKqlText = "";
  let lastFilename = "Exposure-Report.kql";

  const render = () => {
    const cfg = getConfig();
    const res = buildKql(cfg);
    lastKqlText = res.kql;
    lastFilename = res.filename || "Exposure-Report.kql";

    codeEl.innerHTML = highlightKql(res.kql);
    const lineCount = res.kql.split("\n").length;
    if ($("kb-filename")) $("kb-filename").textContent = lastFilename;
    if ($("kb-stat-lines")) $("kb-stat-lines").textContent = `${lineCount} lines`;
    if ($("kb-table-badge")) $("kb-table-badge").textContent = `${res.tables} tables`;
    if ($("kb-stat-platform")) $("kb-stat-platform").textContent = cfg.platform === "sentinel" ? "Sentinel" : "Defender XDR";
    const totalIocs = cfg.iocs.ips.length + cfg.iocs.domains.length + cfg.iocs.hashes.length;
    if ($("kb-ioc-count-badge")) $("kb-ioc-count-badge").textContent = `${totalIocs} IOCs`;

    const prioWrap = $("kb-priority-preview");
    if (prioWrap) {
      prioWrap.innerHTML = res.priorities.map((p) =>
        `<span class="badge ${p.cls}"><strong>${p.level}</strong> ${p.text}</span>`
      ).join("");
    }
  };

  const applyPreset = (key) => {
    const p = PRESETS[key] || PRESETS.openssl;
    $("kb-label").value = p.label;
    $("kb-lookback").value = p.lookback;
    $("kb-cves").value = p.cves;
    $("kb-software").value = p.software;
    $("kb-binaries").value = p.binaries;
    $("kb-libs").value = p.libs;
    $("kb-folder").value = p.folder;
    $("kb-child-preset").value = p.childProfile;
    $("kb-children").value = p.children;
    $("kb-alert-kw").value = p.alertKw;
    $("kb-alert-titles").value = p.alertTitles;
    $("kb-ports").value = p.ports;
    $("kb-exclude").value = p.exclude;
    $("kb-src-cves").checked = p.src.cves;
    $("kb-src-inv").checked = p.src.inv;
    $("kb-src-dll").checked = p.src.dll;
    $("kb-src-proc").checked = p.src.proc;
    $("kb-src-net").checked = p.src.net;
    $("kb-src-alerts").checked = p.src.alerts;
    render();
  };

  // Wire presets
  document.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-preset]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      applyPreset(btn.dataset.preset);
    });
  });

  // Wire platform & output mode segmented controls
  document.querySelectorAll("[data-platform]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-platform]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.platform = btn.dataset.platform;
      render();
    });
  });

  document.querySelectorAll("[data-outmode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-outmode]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.outmode = btn.dataset.outmode;
      render();
    });
  });

  // Child preset selector
  $("kb-child-preset").addEventListener("change", (e) => {
    const val = e.target.value;
    if (CHILD_PROFILES[val]) {
      $("kb-children").value = CHILD_PROFILES[val].join(", ");
      render();
    }
  });

  // Auto-enable TVM CVEs toggle when user types a CVE ID
  $("kb-cves").addEventListener("input", () => {
    if (/CVE-\d{4}-\d+/i.test($("kb-cves").value)) {
      $("kb-src-cves").checked = true;
    }
    render();
  });

  // Smart Paste & Refang IOC Auto-Extractor
  const extractIocsFromText = (raw) => {
    const clean = String(raw || "")
      .replace(/hxxps?/gi, (m) => m.toLowerCase().startsWith("hxxps") ? "https" : "http")
      .replace(/\[\.\]/g, ".")
      .replace(/\(\.\)/g, ".")
      .replace(/\[:\]/g, ":");

    const ipMatches = clean.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || [];
    const ips = Array.from(new Set(ipMatches)).filter((ip) =>
      !/^(10\.|127\.|0\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)
    );

    const hashMatches = clean.match(/\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b/g) || [];
    const hashes = Array.from(new Set(hashMatches.map((h) => h.toLowerCase())));

    const urlMatches = clean.match(/https?:\/\/[^\s"'<>)\]]+/gi) || [];
    const domMatches = clean.match(/\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|cc|me|co|uk|nz|au|de|fr|nl|tk|pw|su|vip|online|site|cloud|shop|live)\b/gi) || [];
    const domains = Array.from(new Set([...urlMatches, ...domMatches.map((d) => d.toLowerCase())]))
      .filter((d) => !/(nvd\.nist\.gov|github\.com|cisa\.gov|microsoft\.com|first\.org|otx\.alienvault\.com)/i.test(d));

    return { ips, domains, hashes };
  };

  const mergeIntoTextarea = (id, items) => {
    if (!items || items.length === 0) return;
    const existing = splitList($(id).value);
    const merged = Array.from(new Set([...existing, ...items]));
    $(id).value = merged.join(", ");
  };

  if ($("kb-ioc-extract")) {
    $("kb-ioc-extract").addEventListener("click", () => {
      const raw = $("kb-ioc-raw").value;
      if (!raw.trim()) return;
      const found = extractIocsFromText(raw);
      mergeIntoTextarea("kb-ioc-ips", found.ips);
      mergeIntoTextarea("kb-ioc-domains", found.domains);
      mergeIntoTextarea("kb-ioc-hashes", found.hashes);
      if (found.ips.length + found.domains.length + found.hashes.length > 0) {
        $("kb-src-iocs").checked = true;
      }
      $("kb-ioc-raw").value = "";
      render();
    });
  }

  ["kb-ioc-ips", "kb-ioc-domains", "kb-ioc-hashes"].forEach((id) => {
    $(id).addEventListener("input", () => {
      if (splitList($(id).value).length > 0) $("kb-src-iocs").checked = true;
      render();
    });
  });

  // Instant CVE -> PoC / EPSS / Known IOCs Auto-Lookup & Auto-Build
  let cachedIocDb = null;
  const loadIocDb = async () => {
    if (cachedIocDb) return cachedIocDb;
    try {
      const res = await fetch("/cve-iocs.json");
      cachedIocDb = res.ok ? await res.json() : { cves: {} };
    } catch (_) {
      cachedIocDb = { cves: {} };
    }
    return cachedIocDb;
  };

  const detectPresetFromText = (text) => {
    const t = String(text || "").toLowerCase();
    if (/(cisco|anyconnect|secure firewall|asa|ftd)/.test(t)) return "cisco";
    if (/(fortinet|fortiweb|fortigate|forticlient|fortios)/.test(t)) return "fortinet";
    if (/(apache|tomcat|httpd|activemq)/.test(t)) return "apache";
    if (/(iis|internet information services|exchange server|sharepoint|asp\.net)/.test(t)) return "iis";
    if (/(ivanti|pulse secure|connect secure|epm|mobileiron)/.test(t)) return "ivanti";
    if (/(vmware|esxi|vcenter|vmtools)/.test(t)) return "vmware";
    if (/(openssl|libssl|libcrypto)/.test(t)) return "openssl";
    if (/(java|jdk|jre|openjdk|log4j)/.test(t)) return "java";
    if (/(7-zip|7zip)/.test(t)) return "sevenzip";
    if (/(screenconnect|anydesk|teamviewer|n-able|simplehelp|openssh)/.test(t)) return "rmm";
    return null;
  };

  const runCveLookup = async (rawCve) => {
    const match = String(rawCve || "").toUpperCase().match(/CVE-\d{4}-\d{4,7}/);
    const out = $("kb-lookup-result");
    if (!match) {
      if (out) {
        out.classList.remove("is-hidden");
        out.innerHTML = '<div class="metric-dim">Enter a valid CVE ID like <code>CVE-2026-131524</code> or <code>CVE-2021-44228</code>.</div>';
      }
      return;
    }
    const cve = match[0];
    const year = cve.split("-")[1];
    $("kb-lookup-cve").value = cve;
    const btn = $("kb-lookup-btn");
    if (btn) btn.textContent = "⏳ Fetching Intel...";
    if (out) {
      out.classList.remove("is-hidden");
      out.innerHTML = `<div class="metric-dim mono">Querying GHSA, FIRST EPSS, PoC-in-GitHub &amp; local IOC feed for ${cve}...</div>`;
    }

    try {
      const [iocDb, ghsaRes, epssRes, pocRes] = await Promise.all([
        loadIocDb(),
        fetch(`https://api.github.com/advisories?cve_id=${encodeURIComponent(cve)}`).then((r) => r.ok ? r.json() : []).catch(() => []),
        fetch(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cve)}`).then((r) => r.ok ? r.json() : null).catch(() => null),
        fetch(`https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/${year}/${cve}.json`).then((r) => r.ok ? r.json() : []).catch(() => [])
      ]);

      const adv = Array.isArray(ghsaRes) && ghsaRes.length > 0 ? ghsaRes[0] : null;
      const summary = adv ? (adv.description || adv.summary || "") : "";
      const cvssScore = adv ? Math.max(adv.cvss?.score || 0, adv.cvss_severities?.cvss_v3?.score || 0, adv.cvss_severities?.cvss_v4?.score || 0) : 0;
      const epssData = epssRes && Array.isArray(epssRes.data) && epssRes.data[0] ? epssRes.data[0] : null;
      const epssPct = epssData ? `${(parseFloat(epssData.epss) * 100).toFixed(2)}%` : null;

      const baked = (iocDb && iocDb.cves && iocDb.cves[cve]) ? iocDb.cves[cve] : null;
      const livePocs = Array.isArray(pocRes) ? pocRes.sort((a, b) => (b.stargazers_count || 0) - (a.stargazers_count || 0)).slice(0, 5).map((p) => ({
        name: p.name, url: p.html_url, stars: p.stargazers_count || 0, desc: p.description || ""
      })) : [];
      const pocs = livePocs.length > 0 ? livePocs : (baked?.pocs || []);
      const ips = baked?.ips || [];
      const domains = baked?.domains || [];
      const hashes = baked?.hashes || [];

      // Auto-configure KQL Builder!
      const detectedPreset = detectPresetFromText(summary);
      if (detectedPreset) {
        applyPreset(detectedPreset);
        document.querySelectorAll("[data-preset]").forEach((b) => b.classList.toggle("active", b.dataset.preset === detectedPreset));
      } else {
        applyPreset("custom");
        document.querySelectorAll("[data-preset]").forEach((b) => b.classList.remove("active"));
        const pkg = adv?.vulnerabilities?.[0]?.package?.name || "";
        $("kb-label").value = pkg ? `${cve}-${pkg}` : cve;
        $("kb-software").value = pkg || "";
        $("kb-binaries").value = "";
        $("kb-libs").value = "";
        $("kb-alert-kw").value = cve;
        $("kb-src-inv").checked = Boolean(pkg);
        $("kb-src-dll").checked = false;
        $("kb-src-proc").checked = false;
        $("kb-src-net").checked = false;
      }

      $("kb-cves").value = cve;
      $("kb-src-cves").checked = true;
      $("kb-ioc-ips").value = ips.join(", ");
      $("kb-ioc-domains").value = domains.join(", ");
      $("kb-ioc-hashes").value = hashes.join(", ");
      $("kb-src-iocs").checked = (ips.length + domains.length + hashes.length) > 0;
      render();

      const escHtml = (s) => String(s || "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
      const totalIocs = ips.length + domains.length + hashes.length;
      const pocHtml = pocs.length > 0
        ? `<div class="cve-poc-list"><span class="badge badge-danger">PUBLIC PoCs (${pocs.length})</span>${pocs.map((p) => `<a class="badge badge-muted" href="${escHtml(p.url)}" target="_blank" rel="noopener">★${p.stars} ${escHtml(p.name)}</a>`).join("")}</div>`
        : "";
      const iocStatusBadge = totalIocs > 0
        ? `<span class="badge badge-accent">✓ ${totalIocs} Known IOCs auto-loaded into KQL</span>`
        : `<span class="badge badge-muted">No cached IP/Hash IOCs yet — grab from OTX/GreyNoise below &amp; paste into Smart Extract</span>`;

      if (out) {
        out.innerHTML = `
          <div class="cve-lookup-meta">
            <span class="badge badge-accent">✓ KQL Built for ${escHtml(cve)}</span>
            ${cvssScore > 0 ? `<span class="cvss-pill ${cvssScore >= 9.8 ? "cvss-max" : "cvss-high"}">CVSS ${cvssScore.toFixed(1)}</span>` : ""}
            ${epssPct ? `<span class="epss-pill epss-high">EPSS ${escHtml(epssPct)}</span>` : ""}
            ${detectedPreset ? `<span class="badge badge-cyan">Matched Preset: ${escHtml(detectedPreset)}</span>` : ""}
            ${iocStatusBadge}
          </div>
          ${summary ? `<p class="cve-lookup-desc">${escHtml(summary.slice(0, 280))}${summary.length > 280 ? "…" : ""}</p>` : ""}
          ${pocHtml}
          <div class="cve-lookup-pivots">
            <span class="metric-dim mono" style="font-size:0.72rem;">Pull live IOCs:</span>
            <a class="mini-tab" href="https://otx.alienvault.com/indicator/cve/${encodeURIComponent(cve)}" target="_blank" rel="noopener">AlienVault OTX ↗</a>
            <a class="mini-tab" href="https://viz.greynoise.io/query/cve:${encodeURIComponent(cve)}" target="_blank" rel="noopener">GreyNoise Scanners ↗</a>
            <a class="mini-tab" href="https://www.virustotal.com/gui/search/${encodeURIComponent(cve)}" target="_blank" rel="noopener">VirusTotal ↗</a>
            <a class="mini-tab" href="https://www.shodan.io/search?query=vuln:${encodeURIComponent(cve)}" target="_blank" rel="noopener">Shodan ↗</a>
            <a class="mini-tab" href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}" target="_blank" rel="noopener">NVD ↗</a>
          </div>
        `;
      }
    } finally {
      if (btn) btn.textContent = "🔍 Pull CVE & Build KQL";
    }
  };

  if ($("kb-lookup-btn")) {
    $("kb-lookup-btn").addEventListener("click", () => runCveLookup($("kb-lookup-cve").value));
  }
  if ($("kb-lookup-cve")) {
    $("kb-lookup-cve").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        runCveLookup($("kb-lookup-cve").value);
      }
    });
  }
  document.querySelectorAll("[data-quick-cve]").forEach((btn) => {
    btn.addEventListener("click", () => runCveLookup(btn.dataset.quickCve));
  });

  // Live re-render on all form changes
  document.querySelectorAll(".builder-controls input, .builder-controls textarea, .builder-controls select").forEach((el) => {
    if (el.id !== "kb-cves" && el.id !== "kb-child-preset") {
      el.addEventListener("input", render);
      el.addEventListener("change", render);
    }
  });

  // Copy KQL
  $("kb-copy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(lastKqlText);
      const orig = $("kb-copy").textContent;
      $("kb-copy").textContent = "✓ Copied!";
      setTimeout(() => { $("kb-copy").textContent = orig; }, 1600);
    } catch (_) {}
  });

  // Download .kql file
  $("kb-download").addEventListener("click", () => {
    const blob = new Blob([lastKqlText], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = lastFilename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  });

  // Share pre-configured link via URL hash
  $("kb-share").addEventListener("click", async () => {
    const payload = {
      l: $("kb-label").value,
      lb: $("kb-lookback").value,
      p: state.platform,
      m: state.outmode,
      c: $("kb-cves").value,
      sw: $("kb-software").value,
      b: $("kb-binaries").value,
      lib: $("kb-libs").value,
      f: $("kb-folder").value,
      ch: $("kb-children").value,
      ak: $("kb-alert-kw").value,
      at: $("kb-alert-titles").value,
      pt: $("kb-ports").value,
      ex: $("kb-exclude").value,
      s: [$("kb-src-cves").checked, $("kb-src-inv").checked, $("kb-src-dll").checked, $("kb-src-proc").checked, $("kb-src-net").checked, $("kb-src-alerts").checked].map(Number),
      o: [$("kb-opt-exposed-only").checked, $("kb-opt-active-only").checked, $("kb-opt-legacy").checked, $("kb-opt-waves").checked, $("kb-opt-actions").checked].map(Number)
    };
    const encoded = btoa(unescape(encodeURIComponent(JSON.stringify(payload))));
    const shareUrl = `${window.location.origin}${window.location.pathname}#cfg=${encoded}`;
    history.replaceState(null, "", `#cfg=${encoded}`);
    try {
      await navigator.clipboard.writeText(shareUrl);
      const orig = $("kb-share").textContent;
      $("kb-share").textContent = "✓ Link Copied!";
      setTimeout(() => { $("kb-share").textContent = orig; }, 1800);
    } catch (_) {}
  });

  // Reset
  $("kb-reset").addEventListener("click", () => {
    history.replaceState(null, "", window.location.pathname);
    state.platform = "xdr";
    state.outmode = "device";
    document.querySelectorAll("[data-platform]").forEach((b) => b.classList.toggle("active", b.dataset.platform === "xdr"));
    document.querySelectorAll("[data-outmode]").forEach((b) => b.classList.toggle("active", b.dataset.outmode === "device"));
    $("kb-opt-exposed-only").checked = false;
    $("kb-opt-active-only").checked = false;
    $("kb-opt-legacy").checked = true;
    $("kb-opt-waves").checked = true;
    $("kb-opt-actions").checked = true;
    document.querySelectorAll("[data-preset]").forEach((b) => b.classList.toggle("active", b.dataset.preset === "openssl"));
    applyPreset("openssl");
  });

  // Hydrate from shared #cfg= URL hash or ?cve= query param if present!
  const hydrateFromUrl = () => {
    const hash = window.location.hash || "";
    if (hash.startsWith("#cfg=")) {
      try {
        const d = JSON.parse(decodeURIComponent(escape(atob(hash.slice(5)))));
        if (d.l !== undefined) $("kb-label").value = d.l;
        if (d.lb) $("kb-lookback").value = d.lb;
        if (d.p) {
          state.platform = d.p;
          document.querySelectorAll("[data-platform]").forEach((b) => b.classList.toggle("active", b.dataset.platform === d.p));
        }
        if (d.m) {
          state.outmode = d.m;
          document.querySelectorAll("[data-outmode]").forEach((b) => b.classList.toggle("active", b.dataset.outmode === d.m));
        }
        if (d.c !== undefined) $("kb-cves").value = d.c;
        if (d.sw !== undefined) $("kb-software").value = d.sw;
        if (d.b !== undefined) $("kb-binaries").value = d.b;
        if (d.lib !== undefined) $("kb-libs").value = d.lib;
        if (d.f !== undefined) $("kb-folder").value = d.f;
        if (d.ch !== undefined) $("kb-children").value = d.ch;
        if (d.ak !== undefined) $("kb-alert-kw").value = d.ak;
        if (d.at !== undefined) $("kb-alert-titles").value = d.at;
        if (d.pt !== undefined) $("kb-ports").value = d.pt;
        if (d.ex !== undefined) $("kb-exclude").value = d.ex;
        if (Array.isArray(d.s) && d.s.length === 6) {
          ["kb-src-cves", "kb-src-inv", "kb-src-dll", "kb-src-proc", "kb-src-net", "kb-src-alerts"].forEach((id, i) => {
            $(id).checked = Boolean(d.s[i]);
          });
        }
        if (Array.isArray(d.o) && d.o.length === 5) {
          ["kb-opt-exposed-only", "kb-opt-active-only", "kb-opt-legacy", "kb-opt-waves", "kb-opt-actions"].forEach((id, i) => {
            $(id).checked = Boolean(d.o[i]);
          });
        }
        document.querySelectorAll("[data-preset]").forEach((b) => b.classList.remove("active"));
        render();
        return true;
      } catch (_) {}
    }

    const params = new URLSearchParams(window.location.search);
    const cveParam = params.get("cve");
    const swParam = params.get("software");
    if (cveParam || swParam) {
      if (cveParam && !swParam) {
        runCveLookup(cveParam);
        return true;
      }
      applyPreset("custom");
      document.querySelectorAll("[data-preset]").forEach((b) => b.classList.remove("active"));
      if (swParam) {
        $("kb-label").value = swParam;
        $("kb-software").value = swParam.toLowerCase();
        $("kb-binaries").value = "";
        $("kb-libs").value = "";
        $("kb-alert-kw").value = swParam;
        $("kb-src-dll").checked = false;
        $("kb-src-proc").checked = false;
        $("kb-src-net").checked = false;
      }
      if (cveParam) {
        $("kb-cves").value = cveParam;
        $("kb-src-cves").checked = true;
      }
      render();
      return true;
    }
    return false;
  };

  if (!hydrateFromUrl()) {
    applyPreset("openssl");
  }
})();
