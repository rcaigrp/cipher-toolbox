rule CodeIgniter4_Upload_Bypass_Filenames {
    meta:
        description = "Flags suspicious upload filenames: trailing dots, or php/phtml/phar segment before an image extension"
        reference = "CVE-2026-142155"
        author = "cipher kit"
        date = "2026-12-02"
    strings:
        $ext = /\.(php|phtml|phar|inc|cgi|htaccess)([.\s;|]|$)/i
        $dots = /\.+$/
        $img = /\.(jpg|jpeg|png|gif|webp|bmp|svg|ico)$/i
    condition:
        ($ext and $img) or $dots
}
