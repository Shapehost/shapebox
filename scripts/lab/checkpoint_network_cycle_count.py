"""Exact requested cycle accounting shared by launcher and witness controller."""
def validate_cycle_count(report, expected):
    if type(expected) is not int or expected not in (2,100):
        raise ValueError('Expected network cycles must be 2 or 100')
    product=report.get('linux_product_candidate') or {}
    for name in ('managed_checkpoint','checkpoint_network'):
        value=product.get(name) or {}
        if value.get('completed') is not True or type(value.get('cycles')) is not list or len(value['cycles'])!=expected:
            raise ValueError('Requested managed/network cycle count not completed')
    return expected

MAX_NETWORK_REQUESTS=200000
MAX_NETWORK_LEDGER_BYTES=128<<20
MAX_WITNESS_SAMPLE_BYTES=128<<20

def run_budgets(cycles):
    if type(cycles) is not int or cycles not in (2,100):raise ValueError('Network cycle budget must be 2 or 100')
    fixture=1800+360*cycles
    launcher=fixture+1800
    controller=launcher+600
    return dict(fixture=fixture,launcher=launcher,controller=controller,sampler=controller+120)

MAX_SAMPLER_SECONDS=run_budgets(100)['sampler']
MAX_WITNESS_SAMPLE_ROWS=MAX_SAMPLER_SECONDS*10+1
