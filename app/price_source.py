"""Read only the two approved public documentation pages. No API credentials."""
from decimal import Decimal
from html.parser import HTMLParser
from http.client import HTTPSConnection
import json
import re
import time

from . import ai_pricing as prices

HOST = 'developers.openai.com'
MAIN = '/api/docs/pricing'
MINI = '/api/docs/models/gpt-5-mini'
LIMIT = 2_000_000


def fetch(path):
    if path not in (MAIN, MINI):
        raise ValueError('Unknown pricing source')
    deadline = time.monotonic() + 15
    connection = HTTPSConnection(HOST, timeout=5)
    try:
        connection.request('GET', path, headers={'Accept': 'text/html'})
        response = connection.getresponse()
        if response.status != 200 or response.headers.get_content_type() != 'text/html':
            raise ValueError('Unexpected response from pricing source')
        data = bytearray()
        while True:
            part = response.read1(65536)
            if len(data) + len(part) > LIMIT or time.monotonic() > deadline:
                raise ValueError('Pricing response exceeded a limit')
            if not part:
                if response.length:
                    raise ValueError('Incomplete pricing response')
                return data.decode('utf-8')
            data.extend(part)
    finally:
        connection.close()


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('Duplicate pricing field')
    return result


class Tables(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tables = {}

    def handle_starttag(self, tag, attrs):
        if tag != 'astro-island' or dict(attrs).get('component-export') != 'TextTokenPricingTables':
            return
        props = json.loads(unique(attrs)['props'], parse_float=Decimal, parse_int=Decimal,
                           object_pairs_hook=unique)
        tier = scalar(props['tier'])
        if tier not in ('standard', 'batch', 'fast', 'ultrafast') or tier in self.tables:
            raise ValueError('Unexpected or duplicate price tier')
        self.tables[tier] = rows(props['rows'])
        if tier == 'batch':
            self.tables['flex'] = rows(props['alternateRows'])


def scalar(cell):
    kind, value = cell
    if kind != 0:
        raise ValueError('Unexpected cell')
    return value


def rows(table):
    kind, entries = table
    if kind != 1:
        raise ValueError('Unexpected table')
    result = {}
    for kind, cells in entries:
        if kind != 1:
            raise ValueError('Unexpected row')
        model = scalar(cells[0])
        if isinstance(model, dict):
            model = scalar(model['label'])
        if model not in prices.RATES:
            continue
        if model in result:
            raise ValueError('Duplicate model')
        result[model] = [scalar(cell) for cell in cells[1:]]
    return result


def rates(model, values):
    if not all(isinstance(value, Decimal) and value.is_finite() for value in values):
        raise ValueError('Missing numeric rate')
    if prices.RATES[model][3] is None:
        normal, cached, output = values
        write = None
    else:
        normal, cached, write, output = values
    return prices.normalized_rates(
        [str(v) if v is not None else None for v in (normal, cached, output, write)],
        prices.RATES[model])


class Mini(HTMLParser):
    def __init__(self):
        super().__init__()
        self.words = []
        self.standard = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == 'button' and attrs.get('aria-label') == 'Batch API price':
            self.standard.append(attrs.get('aria-checked') == 'false')

    def handle_data(self, data):
        if data.strip():
            self.words.append(data.strip())


def mini_rates(html):
    page = Mini()
    page.feed(html)
    page.close()
    if page.standard != [True] or 'gpt-5-mini-2025-08-07' not in page.words:
        raise ValueError('Unexpected GPT-5 mini page')
    amount = r'\$([0-9]+(?:\.[0-9]+)?)'
    matches = re.findall(r'Text tokens Per 1M tokens . Batch API price Input ' + amount +
                         ' Cached input ' + amount + ' Output ' + amount + r'(?= |$)', ' '.join(page.words))
    (values,) = matches
    return rates('gpt-5-mini', list(map(Decimal, values)))


def download():
    page = Tables()
    page.feed(fetch(MAIN))
    page.close()
    result = {}
    for model in prices.RATES:
        if model == 'gpt-5-mini' and model not in page.tables['standard']:
            result[model] = mini_rates(fetch(MINI))
            continue
        base = page.tables['standard'][model]
        result[model] = rates(model, base)
        # The application derives tier prices by multiplying the standard rates.
        # A vendor change to those ratios needs a release, not a new base price.
        for tier, factor in prices.tier_multipliers(model).items():
            if tier in ('default', 'priority'):
                continue
            if page.tables[tier][model] != [v * Decimal(factor) for v in base]:
                raise ValueError('Processing tier changed')
    return result
