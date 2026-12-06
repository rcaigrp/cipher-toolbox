title: Crypto verification failure hunt (pseudo-SQL / SIEM)
description: Hunt for repeated cryptographic validation failures grouped by source
query:
  FROM logs
  WHERE event_category IN ('tls_handshake','cert_validation','jwt_verify','sig_verify')
  GROUP BY source_ip, event_type
  HAVING count > 20
