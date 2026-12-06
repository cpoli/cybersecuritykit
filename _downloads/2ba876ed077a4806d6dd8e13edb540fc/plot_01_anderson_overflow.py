r"""
Anderson's unchecked-length overflow (Anderson, 1972)
=====================================================

James P. Anderson's report for the US Air Force described the attack that
would dominate software security for forty years: a supervisor routine that
"does not check the source and destination addresses properly" lets a user
write past a buffer and over data the supervisor trusts. The toy monitor reads
a length byte and then that many bytes into an 8-byte buffer that sits right
in front of a ``privileged`` flag. Asking for 9 bytes sets the flag:

.. math::

   \text{buffer}[i] \text{ for } i = 8 \text{ is } \text{privileged}.

Run the attack, then the bounds-checked monitor Anderson called for.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.software.visualizers import plot_memory_map

sw = csk.software

# %%
# An honest request
# -----------------
# Two bytes fit in the buffer, the flag stays zero and the monitor says done.

monitor = sw.monitor_target()
honest = sw.run(monitor, bytes([2]) + b"hi")
print(honest.outcome, honest.output)
assert honest.outcome == "exit" and honest.output == b"done\n"

# %%
# Nine bytes for an eight-byte buffer
# -----------------------------------
# The ninth byte is ``0x01`` and lands on ``privileged``: the monitor runs its
# privileged action (``SHELL "supervisor"`` in the toy VM).

attack = sw.anderson_overflow()
print(attack.outcome, attack.shell_command)
assert attack.shell_command == b"supervisor"
buffer, flag = monitor.address("buffer"), monitor.address("privileged")
print(f"buffer at {buffer:#06x}, privileged at {flag:#06x}")
assert flag == buffer + 8

# %%
# The fix: check the length
# -------------------------
# The bounds-checked monitor refuses any length over 8.

fixed = sw.anderson_overflow(bounds_checked=True)
print(fixed.outcome, fixed.output)
assert fixed.outcome == "exit" and fixed.shell_command is None

# %%
# Where the bytes go
# ------------------
# In 1972, as in the toy VM by default, every mapped byte is readable, writable
# and executable, so nothing but the program's own checks guards the flag.

ax = plot_memory_map(sw.memory_map(monitor))
ax.set_title("Memory of the toy monitor")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Find the shortest input that still sets the flag, and show that any nonzero
# ninth byte works. What does a length byte of 255 do to the monitor?
#
# A worked solution is in :doc:`/exercises/software`.
