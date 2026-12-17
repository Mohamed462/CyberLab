"""Build an offline, aggregate-only report without importing the live server."""
import json
from pathlib import Path
from collections import Counter
from datetime import datetime

ROOT = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent
LEVELS = ('critical','high','medium','low','log')

def summarize(scan, traffic, network):
    counts = [scan['severities'][key] for key in LEVELS]
    numbers = counts + [scan['total'], traffic['packets'], network['open_ports']]
    if scan['available'] is not True or any(type(n) is not int or n < 0 for n in numbers):
        raise ValueError('Missing or invalid totals')
    if sum(counts) != scan['total'] or network['host'] != scan['target']:
        raise ValueError('Inconsistent summary or host')
    if set(scan['severities']) != set(LEVELS):
        raise ValueError('Unexpected summary category')
    if not isinstance(network['host'], str) or not network['host'].strip():
        raise ValueError('Missing host')
    if not isinstance(network['ports'], list) or sum(
        entry['state'] == 'open' for entry in network['ports']
    ) != network['open_ports']:
        raise ValueError('Port count mismatch')
    dates = []
    for field in ('scan_start', 'scan_end'):
        value = scan[field]
        if not isinstance(value, str) or not value.endswith('Z'):
            raise ValueError('Expected UTC timestamp')
        dates.append(datetime.fromisoformat(value[:-1] + '+00:00'))
    if dates[1] < dates[0]:
        raise ValueError('Invalid time range')
    rows = scan['vulns']
    if not isinstance(rows, list) or any(
        not isinstance(row, dict) or not isinstance(row.get('family'), str)
        or not row['family'].strip() or row.get('severity') not in LEVELS
        for row in rows
    ):
        raise ValueError('Invalid detail row')
    details = Counter(row['severity'] for row in rows)
    if set(details) - set(LEVELS) or any(details[k] > n for k,n in zip(LEVELS, counts)):
        raise ValueError('Inconsistent detail counts')
    return dict(counts=counts, details=[details[k] for k in LEVELS],
                date=scan['scan_end'], packets=traffic['packets'], ports=network['open_ports'],
                families=[Counter(row['family'] for row in rows if row['severity']==k) for k in LEVELS])

def read_summary():
    return summarize(*(json.loads((ROOT/'data'/f'{name}.json').read_text()) for name in ('openvas','pcap','nmap')))


def chat_counts():
    result = read_summary()
    counts = dict(zip(LEVELS, result['counts']))
    counts.update(total=sum(result['counts']), details=sum(result['details']),
                  packets=result['packets'], ports=result['ports'])
    return 'window.emberCounts=Object.freeze(' + json.dumps(counts) + ');\n'


def build():
    result = read_summary()
    page = (HERE/'template.html').read_text()
    for marker, filename in [('STYLE','style.css'),('SCRIPT','app.js')]:
        page = page.replace('/*'+marker+'*/', (HERE/filename).read_text())
    return page.replace('/*DATA*/',json.dumps(result).replace('<',r'\u003c'))

if __name__ == '__main__':
    (ROOT/'platform/static/review.html').write_text(build())
    (ROOT/'platform/static/orbit/counts.js').write_text(chat_counts())
