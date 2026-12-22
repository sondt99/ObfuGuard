Inputs for `match_check.py`.

Each `*.txt` is fed to `shared_tail.exe` and to its `.cff.exe` / `.junk.exe` variants on stdin; all three must agree on stdout, stderr and exit code. Varying the input is the point: a single canned run cannot tell an obfuscator that corrupted a rarely-taken branch from one that did not.

Values are kept well inside `int` range on purpose. `classify()` accumulates into a signed `int` masked to `0x7FFFFFFF` and then adds the seed, so a seed near `INT_MAX` would overflow — signed overflow is undefined behaviour, and a test whose baseline is undefined cannot be a regression oracle.
