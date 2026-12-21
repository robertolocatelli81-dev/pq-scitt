# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Roberto Locatelli
"""From 0.4.0 this name is the Ed25519 order check of omega-nucleo-comune (`pq_scitt/_nucleo/ed25519_order.py`, copied
by nucleo_sync.py), kept for code that imports `pq_scitt.ed25519_order`: the two names are one module."""
import sys

from pq_scitt._nucleo import ed25519_order as _nucleo_module

sys.modules[__name__] = _nucleo_module
