rule n2n_supernode_memory_exposure {
    meta:
        description = "Detect potential memory exposure in n2n supernode"
        author = "Cipher - Ryan's lab"
        reference = "CVE-2026-136404"
        date = "2026-11-28"
    
    strings:
        $n2n_signature = "n2n_supernode" wide ascii
        
    condition:
        $n2n_signature
}