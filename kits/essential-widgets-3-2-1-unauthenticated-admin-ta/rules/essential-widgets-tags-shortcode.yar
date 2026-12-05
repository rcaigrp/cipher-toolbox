rule Essential_Widgets_Vulnerable_Tags_Shortcode
{
    meta:
        description = "Flags Essential Widgets (<=3.2.1) shortcode handler passing topic_count_scale_callback unvalidated into wp_tag_cloud"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-142685"
        date = "2026-12-05"
    strings:
        $a = "topic_count_scale_callback"
        $b = "wp_tag_cloud"
        $c = "ew_tags_render_shortcode"
    condition:
        $a and $b and $c
}
