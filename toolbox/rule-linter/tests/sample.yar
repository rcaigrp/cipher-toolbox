rule Sample {
    strings:
        $a = "payload"
    condition:
        $a
}
