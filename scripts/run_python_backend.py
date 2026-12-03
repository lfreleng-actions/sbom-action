# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Run python_backend by path, from wherever the caller stands.

The action starts this as 'python -I scripts/run_python_backend.py'.
-I leaves the working directory, the script's own directory, PYTHON*
variables and the user site out of the module path, so nothing in the
checkout can shadow an import. This puts the action's own directory,
the parent of this file, first on the path in their place, so the
'scripts' package imports from the action and never from the checkout.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.python_backend import main

if __name__ == "__main__":
    sys.exit(main(sys.argv))
