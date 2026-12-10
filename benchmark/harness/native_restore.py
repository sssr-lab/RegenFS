"""A method's own restore reported failure.

Raised only where a bridge calls the method's native restore and the method
itself says it could not restore. The row ends as native_restore_failed: a
result of the method, not a harness error, so the ledger continues. Checks
the harness makes after a restore keep raising their own errors.
"""


class NativeRestoreFailed(RuntimeError):
    def __init__(self, system, detail):
        super().__init__('%s native restore reported failure: %s' % (system, str(detail)[:2000]))
        self.system = system
