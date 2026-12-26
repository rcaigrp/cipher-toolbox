<!-- dive, 2026-12-25 09:41 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Adminer pre-auth RCE via the PostgreSQL connection path (GHSA-ppcf-545x-q33p / PKSA-spqx-vywz-bqz9 — no CVE id at publication)**

## What it is
A pre-authentication remote code execution in Adminer, fixed in **6.3.4**. The maintainer rates it **9.8 out of 10**. The supplied article does not give a CVSS vector.

Mechanism, as described in the article:
1. Adminer connects to the database server named by the visitor before checking the login; the password is checked afterwards, so a strong password does not help.
2. A NUL byte in the database name truncates the PHP connection string and a closing quote is lost.
3. The attacker-typed username is then read as connection options. One option makes OpenSSL load a file as a program library, and the attacker sends that file in the same request.
4. In the published test, the uploaded file ran a test command as the Adminer account inside the official image.

Version history matters: **6.3.1 added a NUL check to the plain `pgsql` driver only**; the PDO variant had none. A request parameter lets the visitor pick the PDO path even where both are installed. Version 6.3.4 puts the check in shared PDO code, which the advisory says covers every PDO driver.

## Attack vector & preconditions
The published attack needs all four conditions below:

| Precondition | Notes |
|---|---|
| `pdo_pgsql` is present in the PHP runtime | Depends on the PHP install, not which database the team uses; MySQL-only deployments may still have it |
| Web server can connect out to a host the attacker controls | The article lists this as a prerequisite |
| Temporary directory allows programs to run | The article lists this as a prerequisite |
| OpenSSL 3.x with engine support is in use | The article lists this as a prerequisite |

Execution is as the **web server account, not root**; no Docker host escape has been demonstrated. In the official Docker image that account owns the web directory, so an attacker could change Adminer itself and collect database logins entered into it, according to the advisory.

## Who is exposed
- **Every Adminer release through 6.3.3.** The 5.x line is affected, and the project listed no fixed 5.x release at publication.
- Both official **6.x Docker builds** install the driver. The advisory demonstrates the attack on the **6.3.3, 6.3.2, 5.4.2, and 5.0.6** images, and on 6.3.3 under **Debian 13 with Apache/mod_php** and **nginx with PHP-FPM**.
- Docker Hub counts more than **100 million pulls** of the image, a download count rather than a count of running copies.

## Exploitation status
- **No attacks on real installations had been publicly reported** by publication time.
- The advisory includes a working proof of concept.
- The flaw had no CVE number at publication. It is tracked as **GHSA-ppcf-545x-q33p** and **PKSA-spqx-vywz-bqz9**.
- The supplied article does not state whether the flaw is in CISA KEV.

## Vendor response and Docker status
- The maintainer shipped **6.3.4** and a same-day advisory, crediting researcher **thecasual**. The release also fixes **GHSA-g58q-jvwr-x3pg**, where importing a database dump could execute text from a table row as the administrator's own SQL on MySQL and MariaDB.
- Shortly after 3:30 p.m. UTC on Dec 25, the `latest` tag still pointed to **6.3.2**. The current tags had been pushed the prior week, before the fix existed. Docker users were advised to verify the version inside the running container and recreate it after updating.

## Detection
The article advises searching web access logs for requests where the `db` parameter carries `%00` and the username carries `sslkey`, then tracing artefacts left by the maintainer's tests. These example queries are generic hunting ideas, not quoted advisory syntax:

```text
# Encoded NUL in query string
index=web sourcetype=access_combined uri_query="*%00*"
| stats count by clientip, uri, useragent, sc_status

# sslkey in a request with a db parameter
index=web uri_query="*db=*" AND uri_query="*sslkey*"

# Web-tier egress; correlate by time with matching web requests
index=network src_ip=<web_tier> dest_port=5432
```

Also compare deployed Adminer files with known-good copies. Confirm that the log pipeline preserves `%00` before treating an absence of matches as meaningful.

## Mitigation and patching
1. Replace deployed PHP files with **6.3.4 or later** and search for old copies under other filenames. The 5.x line is affected, and no fixed 5.x release was listed at publication.
2. Until updated, limit access to the login page at the network or web-server level. The advisory says the login-ip plugin does not stop this attack; HTTP authentication in front of Adminer and blocking requests with `%00` in the query string are listed as untested options.
3. For Docker, confirm the version inside the running container and recreate it after updating; pulling alone may leave the running container unchanged.
4. Review logs for the indicators above and compare deployed files with known-good copies. Patching does not undo earlier tampering; change database logins created during an installation that may have been tampered with.
