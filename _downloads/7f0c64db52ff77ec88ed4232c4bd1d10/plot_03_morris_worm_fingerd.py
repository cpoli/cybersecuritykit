r"""
The Morris worm's fingerd overflow (Spafford, 1989)
===================================================

On 2 November 1988 Robert Morris's worm reached about six thousand Unix hosts.
One of its ways in was ``fingerd``, which read the request line with
``gets(buf)`` into a 512-byte stack buffer. The worm sent 536 bytes: VAX code
that ran ``execve("/bin/sh")``, followed by a return address pointing back into
the buffer. When ``main`` returned, it returned into the attacker's code:

.. math::

   \underbrace{\text{code}\;\|\;\text{padding}}_{\text{buffer} + \text{canary slot}}
   \;\|\; \underbrace{\&\text{buffer}}_{\text{return address}}.

The toy fingerd has a 32-byte buffer and the toy VM's ``SHELL`` only records
its argument; the worm's propagation is not modelled.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk

sw = csk.software

# %%
# An ordinary request
# -------------------

daemon = sw.fingerd_target()
reply = sw.run(daemon, b"rtm\n")
print(reply.output)
assert reply.outcome == "exit" and reply.output == b"no such user: rtm\n"

# %%
# Building the request
# --------------------
# On an identical machine with no randomization the buffer always sits at the
# same address: the top of the stack minus the buffer and six bytes of frame
# (argument slot, return address and canary slot). The code
# goes first, then padding over the canary slot, then that address.

size = sw.FINGERD_BUFFER
buffer = sw.STACK_TOP - 6 - size
code = sw.shellcode(size, 0)
request = code.ljust(size + 2, b"A") + buffer.to_bytes(2, "little") + b"\n"
print(f"{len(request)} bytes, return address {buffer:#06x}")
print("shellcode:", code.hex(" "))

hijacked = sw.run(daemon, request)
print(hijacked.outcome, hijacked.shell_command)
assert hijacked.shell_command == b"/bin/sh"
assert sw.fingerd_attack().outcome == "shell"

# %%
# The layout of the request
# -------------------------

parts = [("shellcode", len(code)), ("padding", size + 2 - len(code)), ("return address", 2)]
fig, ax = plt.subplots(figsize=(8, 2.2))
left = 0
for name, width in parts:
    ax.barh(0, width, left=left, edgecolor="black")
    ax.text(left + width / 2, 0, name, ha="center", va="center", fontsize=8)
    left += width
ax.set_yticks([])
ax.set_xlabel("byte offset in the request")
ax.set_title("The fingerd request: code, padding, return address")
fig.tight_layout()

plt.show()

# %%
# Exercise
# --------
# Change the return address by 2 bytes either way. Which shifts still reach
# ``SHELL``, and why does Aleph One's NOP sled make the attack tolerant to such
# errors?
#
# A worked solution is in :doc:`/exercises/software`.
