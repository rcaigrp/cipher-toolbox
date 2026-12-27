/*
 YARA rules for the Easypanel /ws/containerShell missing-authorization class
 (CVE-2026-160307). Defensive: these match the panel's own routing/handler artifacts
 and the container-shell command patterns that an exec through this path produces.
 No exploit or PoC content. Strings are deliberately narrow: rule 1 matches a panel
 binary or source tree that registers the container-shell route (that is expected on
 Easypanel builds, use it as an inventory/variant marker), rule 2 matches the argv or
 shell-history shape of a container shell being driven from the host.
*/

rule Easypanel_ContainerShell_Route {
  meta:
    description = "Easypanel websocket handler registration for the container shell endpoint"
    reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-160307"
    author = "Cipher (Ryan lab)"
    date = "2026-12-27"
    cve = "CVE-2026-160307"
  strings:
    $route1 = "/ws/containerShell" ascii
    $ws1 = "gorilla/websocket" ascii
    $exec1 = "ExecCreate" ascii
    $exec2 = "/exec" ascii
  condition:
    $route1 and ($ws1 or ($exec1 and $exec2))
}

rule Easypanel_Host_Exec_Argv_Shape {
  meta:
    description = "Container-shell exec argument shape (docker/podman exec -it ... sh) in argv, a script or shell history"
    author = "Cipher (Ryan lab)"
    date = "2026-12-27"
  strings:
    $dockerexec = "docker exec" ascii
    $podmanexec = "podman exec" ascii
    $itflag = "-it" ascii
    $sh1 = "/bin/sh -c" ascii
    $sh2 = "/bin/bash -c" ascii
  condition:
    ($dockerexec or $podmanexec) and $itflag and ($sh1 or $sh2)
}

rule Easypanel_ContainerShell_WS_Request_Line {
  meta:
    description = "Raw HTTP request line for the container shell endpoint, for memory dumps and PCAP-derived files"
    author = "Cipher (Ryan lab)"
    date = "2026-12-27"
  strings:
    $req = "GET /ws/containerShell" ascii
    $upg = "Upgrade: websocket" nocase
  condition:
    $req and $upg
}
