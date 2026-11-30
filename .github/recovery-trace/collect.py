"""Export only node inventory trace metadata and narrow E2E observations."""
import os
import re
import sys
from pathlib import Path
import xml.etree.ElementTree as ET

ROOT = Path('TestResults/E2E')
FIELDS = {
    'transportGen', 'seq', 'send', 'response', 'wireShape', 'wireRows', 'parse',
    'parse-or-notify', 'shape', 'source', 'rows', 'online', 'subscribed', 'tray',
    'reason', 'clientGen', 'queuedGen', 'readyEpoch', 'readScopeUnavailable', 'unsupported',
}
TRACE = re.compile(r'^\[([\d:. -]+)\] \[INFO\] (?:\[[\w.-]+\] )*\[node\.list\.trace\] (.+)$')
OBS = re.compile(r'\[([\d:.]+)\] \[E2E\] (Connection poll: status=\w+, nodeConnected=(?:True|False), nodePaired=(?:True|False)|Node list ready:|Node list not ready: \[\])')
CASES = {'GatewayStopAndStart_TrayLeavesReadyThenRecovers', 'RepeatedGatewayRestart_TrayAndNodeRecoverEachTime'}

def read_lines(path):
    b = path.read_bytes()
    enc = 'utf-16' if b.startswith((b'\xff\xfe', b'\xfe\xff')) else 'utf-8-sig'
    return b.decode(enc, errors='replace').splitlines()

def run():
    lines = [f'base=3670fcd6cd8849befd86f252b2c64a0f285c21ba head={os.getenv("GITHUB_SHA", "unknown")} gateway=2026.11.12 imageOS={os.getenv("ImageOS", "unknown")} imageVersion={os.getenv("ImageVersion", "unknown")}']
    trace_count = 0
    for path in sorted(ROOT.rglob('openclaw-tray.log')):
        for line in read_lines(path):
            m = TRACE.fullmatch(line)
            if not m:
                continue
            pairs = m[2].split()
            if not all(re.fullmatch(r'[\w-]+=[a-zA-Z0-9-]*', x) and x.split('=',1)[0] in FIELDS for x in pairs):
                continue
            lines.append(f'{m[1]} [node.list.trace] {m[2]}')
            trace_count += 1
    console = ROOT / 'OpenClaw.E2ETests.network-recovery.console.log'
    if console.exists():
        for line in read_lines(console):
            if m := re.search(r'gateway restart attempt ([123]) output:', line):
                lines.append('restart=' + m[1])
            if m := OBS.search(line):
                lines.append(m[1] + ' ' + m[2])
    trx = ROOT / 'OpenClaw.E2ETests.network-recovery.trx'
    seen = set()
    if trx.is_file():
        for node in ET.parse(trx).findall('.//{*}UnitTestResult'):
            case = node.get('testName','').split('.')[-1]
            outcome = node.get('outcome','')
            if case in CASES and outcome in {'Passed','Failed','NotExecuted','Timeout','Aborted'}:
                lines.append(f'test={case} outcome={outcome}')
                if outcome in {'Passed','Failed','Timeout'}:
                    seen.add(case)
    Path('node-list-trace.txt').write_text('\n'.join(lines)+'\n', encoding='utf-8')
    if seen != CASES or trace_count == 0 or not any(' seq=' in x and ' send=attempt' in x for x in lines):
        sys.exit('Incomplete replay evidence; inspect the test step and filtered artifact.')

if __name__ == '__main__':
    run()
