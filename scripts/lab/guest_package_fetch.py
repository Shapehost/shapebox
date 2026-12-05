"""Bounded retries for the candidate fixture's in-guest signed package fetches (TST-013).

Each fetch is one fresh guest exec that only refreshes one signed index or downloads
one verified archive into apt's cache. A retry is a new request, never a replay of an
unknown one: callers pass only results the guest reported as completed. Integrity and
signature failures are never retried and nothing here relaxes apt's verification.
"""
import time

ATTEMPTS=3
BACKOFF_SECONDS=(3,6)
# The in-guest command is stopped before the 30-second guest exec bound so a
# retry never races a still-running apt holding the lists or archive lock.
GUEST_TIMEOUT='timeout --kill-after=2s 24s'
TIMEOUT_EXIT_CODES=(124,137)
APT_NETWORK_OPTIONS='-o Acquire::Retries=0 -o Acquire::http::Timeout=8 -o Acquire::https::Timeout=8'

INTEGRITY_MARKERS=(
    'Hash Sum mismatch','Hashes of expected file','File has unexpected size','Size mismatch',
    'GPG error','NO_PUBKEY','BADSIG','EXPKEYSIG','REVKEYSIG','signatures were invalid',
    "signatures couldn't be verified",'is not signed',"Clearsigned file isn't valid",
    "Signed file isn't valid",'cannot be authenticated','unauthenticated packages',
)
TRANSIENT_MARKERS=(
    'Temporary failure resolving','Could not resolve','Connection timed out','Connection failed',
    'Could not connect','Unable to connect','Failed to connect','Connection reset','Connection refused',
    'Network is unreachable','No route to host','Operation timed out','Could not wait for server fd',
    'Error reading from server','Undetermined Error','Read error','Could not get lock',
    '429  Too Many Requests','500  Internal Server Error','502  Bad Gateway','503  Service Unavailable',
    '504  Gateway Time-out','504  Gateway Timeout',
)


class PackageFetchError(RuntimeError):
    kind='permanent'
    def __init__(self, label, attempts):
        self.label,self.attempts=label,attempts
        super().__init__('Guest package fetch %s failed (%s) after %d attempt(s)' % (label,self.kind,len(attempts)))

class PackageFetchPermanentError(PackageFetchError):
    kind='permanent'

class PackageFetchIntegrityError(PackageFetchError):
    kind='integrity'

class PackageFetchExhaustedError(PackageFetchError):
    kind='transient_exhausted'


def classify(result):
    """Return ok, transient, permanent or integrity for one completed fetch."""
    if not isinstance(result,dict) or type(result.get('exit_code')) is not int or type(result.get('timed_out')) is not bool:
        return 'permanent'
    output=str(result.get('stderr',''))+'\n'+str(result.get('stdout',''))
    if any(marker in output for marker in INTEGRITY_MARKERS):return 'integrity'
    if result['timed_out'] or result['exit_code'] in TIMEOUT_EXIT_CODES:return 'transient'
    if result['exit_code']==0:return 'ok'
    if any(marker in output for marker in TRANSIENT_MARKERS):return 'transient'
    return 'permanent'


def fetch_with_retries(fetch, label, *, attempts=ATTEMPTS, backoff=BACKOFF_SECONDS, sleep=time.sleep, record=None, may_retry=None):
    """Run fetch() until ok; retry only transient failures, at most attempts times."""
    if type(attempts) is not int or not 1<=attempts<=5:raise ValueError('Invalid package fetch attempt bound')
    history=[]
    if record is not None:record.append({'label':label,'attempts':history})
    for index in range(attempts):
        result=fetch()
        kind=classify(result)
        history.append({'attempt':index+1,'classification':kind,
                        'exit_code':result.get('exit_code') if isinstance(result,dict) else None,
                        'timed_out':result.get('timed_out') if isinstance(result,dict) else None})
        if kind=='ok':return result
        if kind=='integrity':raise PackageFetchIntegrityError(label,history)
        if kind=='permanent':raise PackageFetchPermanentError(label,history)
        if index+1==attempts or (may_retry is not None and not may_retry()):
            raise PackageFetchExhaustedError(label,history)
        sleep(backoff[min(index,len(backoff)-1)])
    raise PackageFetchExhaustedError(label,history)


def index_update_argv(source):
    """One signed suite/component index refresh, bounded inside the guest."""
    return ['/bin/sh','-c','set -eu; printf "%s\\n" "$1" >/tmp/candidate-apt-source.list; '
            +GUEST_TIMEOUT+' apt-get -o Dir::Etc::sourcelist=/tmp/candidate-apt-source.list -o Dir::Etc::sourceparts=- '
            '-o APT::Get::List-Cleanup=false -o APT::Update::Error-Mode=any '+APT_NETWORK_OPTIONS+' update','sh',source]


def candidate_version_script(package):
    return 'v=$(apt-cache policy '+package+' | sed -n "s/^  Candidate: //p"); test -n "$v"; test "$v" != "(none)"; '


def download_argv(package):
    """Fetch the candidate archive into apt's cache; apt verifies it against the signed index."""
    return ['/bin/sh','-c','set -eu; '+candidate_version_script(package)
            +GUEST_TIMEOUT+' apt-get -y --no-install-recommends --download-only '+APT_NETWORK_OPTIONS+' install "'+package+'=$v" >&2']


def install_argv(package):
    """Install only from the verified cache; never fetches, so it is never retried."""
    return ['/bin/sh','-c','set -eu; '+candidate_version_script(package)
            +'apt-get -y --no-install-recommends --no-download install "'+package+'=$v" >&2; '
            "dpkg-query -W -f='${Version}' "+package]
