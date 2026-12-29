# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
from pathlib import Path
import hashlib
p=Path(__file__).resolve().parents[1]/"LICENSE"
expected="671df8b978fa59f30fb245c07aac5666f0a8470c3aadcfc9c60d98f6c3352451"
assert hashlib.sha256(p.read_bytes()).hexdigest()==expected, "LICENSE differs from pinned MITNC-1.1 text"
print("MITNC-1.1 pinned license verified")
