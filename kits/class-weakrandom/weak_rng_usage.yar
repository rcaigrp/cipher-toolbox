rule weak_rng_usage {
    meta:
        description = "Detects usage of weak random number generators"
        author = "Cipher - Security Research Kit"
        date = "2026-11-28"
        reference = "CVE-2026-122093, class-weakrandom vulnerability class"
    
    strings:
        $python_random = /random\.randint\([^)]*\)/ nocase
        $python_uniform = /random\.uniform\([^)]*\)/ nocase
        $python_choice = /random\.choice\([^)]*\)/ nocase
        $python_shuffle = /random\.shuffle\([^)]*\)/ nocase
        $c_rand = /\b(rand|random)\s*\(\s*\)/ nocase
        $js_random = /Math\.random\(\)/ nocase
    
    condition:
        (any of ($python_*) or any of ($c_rand) or any of ($js_random))
}