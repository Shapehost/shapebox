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
