date -u +%FT%TZ
ss -tnH state established "( sport = :22 )" | wc -l
pgrep -u ac-m3-forward -l || echo no_forward_procs
ls -d /run/user/999 2>&1 | tail -1
loginctl show-user ac-m3-forward -p State -p Linger 2>&1 | head -2
