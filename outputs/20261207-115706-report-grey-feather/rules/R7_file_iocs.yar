import "hash"
rule grey_feather_detector
{
  meta:
    description = "Detects indicators associated with the grey feather malware campaign."
    author = "CTI-RAG prototype"
  strings:
    $d1 = "supplier-portal.example" ascii wide nocase
    $d2 = "update-check.example.net" ascii wide nocase
    $u1 = "http://203.0.113.5/upd/wsus_helper.exe" ascii wide nocase
    $f1 = "Invoice_Q3_2291.docm" ascii wide nocase
    $f2 = "powershell.exe" ascii wide nocase
    $f3 = "wsus_helper.exe" ascii wide nocase
    $md5 = "e38525b970c1d75e20588f9a4ae73560" ascii wide
  condition:
    any of ($d1, $d2, $u1, $f1, $f2, $f3) or $md5 or hash.sha256("03ef962f768488019da1ef047d0c4ce717450b0c5256c3cded8d79c184417333") or hash.sha256("075e8f4de5845d23e1f889a35f3227500208cb763eb34e14731f222ac670d5b9")
}