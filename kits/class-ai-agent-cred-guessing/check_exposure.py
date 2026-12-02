#!/usr/bin/env python3
"""Read-only exposure check for the class: weak/exposed agent & machine SSH access.
Checks local config (read-only). Never modifies anything."""
import os, re, sys, pwd

issues = []

def check(sshd=None):
    sshd = sshd or '/etc/ssh/sshd_config'
    if not os.path.exists(sshd):
        issues.append(('info','no /etc/ssh/sshd_config'))
        return
    txt = open(sshd,'r',errors='ignore').read()
    vals = {}
    for line in txt.splitlines():
        line=line.split('#',1)[0].strip()
        if not line: continue
        parts=line.split()
        if len(parts)>=2: vals[parts[0].lower()] = parts[1]
    if vals.get('passwordauthentication','yes').lower() in ('yes','true','1'):
        issues.append(('high','PasswordAuthentication enabled (or default yes)'))
    if vals.get('permitrootlogin','yes').lower() in ('yes','true','1'):
        issues.append(('medium','PermitRootLogin enabled'))
    if vals.get('pubkeyauthentication','yes').lower() in ('no','false','0'):
        issues.append(('medium','PubkeyAuthentication disabled'))
    ssh_port = vals.get('port','22')
    issues.append(('info',f'SSH port: {ssh_port}'))

    # agent/automation accounts (non-login shell or specific names)
    try:
        import pwd
        for u in os.listdir('/home'):
            try:
                p = pwd.getpwnam(u)
                if p.pw_shell not in ('/bin/bash','/bin/sh','/usr/bin/bash'):
                    issues.append(('info',f'account {u} shell={p.pw_shell}'))
            except KeyError:
                pass
    except Exception as e:
        issues.append(('info',f'account scan skipped: {e}'))


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Read-only local SSH exposure check.')
    parser.add_argument('sshd_config', nargs='?', default='/etc/ssh/sshd_config', help='path to sshd_config (default /etc/ssh/sshd_config)')
    args = parser.parse_args()
    check(args.sshd_config)
    for sev, msg in issues:
        print(f'[{sev.upper()}] {msg}')
    print(f'Total findings: {len(issues)}')
