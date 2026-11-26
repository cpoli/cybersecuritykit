r"""
The confused deputy (Hardy, 1988)
=================================

At Tymshare, a compiler ran with a "home files" licence so that it could
write a statistics file in its own directory, SYSX. A user asked it to
write debugging output to ``SYSX/BILL``, the billing file, and it did. The
compiler held one bag of authority and served two masters. Under access
control lists the deputy checks its own rights; with capabilities it uses
the caller's:

.. math::

   \text{written}_{\text{ACL}} = [\text{write} \in A[\text{deputy}, o]], \qquad
   \text{written}_{\text{cap}} = [\text{write} \in A[\text{caller}, o]].

Smart-contract platforms met the same problem; see blockchainkit's
`capability history <https://cpoli.github.io/blockchainkit/history/contracts_breakthroughs.html#miller-s-e-language-and-capability-based-security>`_.
"""

# %%
import matplotlib.pyplot as plt

import cybersecuritykit as csk
from cybersecuritykit.access.visualizers import plot_access_matrix

access = csk.access

# %%
# Hardy's matrix
# --------------
# The user may execute the compiler and write its own output file. The
# compiler may write its statistics file, the billing file and the user's
# output.

matrix = access.hardy_matrix()
for obj in matrix.objects:
    user, compiler = sorted(matrix.rights("user", obj)), sorted(matrix.rights("compiler", obj))
    print(f"{obj:10} user={user} compiler={compiler}")

# %%
# Ambient authority
# -----------------
# Under ACLs the compiler writes wherever it may, whoever asked. Writing the
# user's output is fine, but the bill is overwritten on the user's behalf.

for target in ["user/out", "SYSX/BILL"]:
    result = access.confused_deputy(matrix, "user", "compiler", target)
    print(f"acl        {target:10} written={result.written} misused={result.misused}")
assert access.confused_deputy(matrix, "user", "compiler", "SYSX/BILL").misused
assert not access.confused_deputy(matrix, "user", "compiler", "user/out").misused

# %%
# Capabilities
# ------------
# When the user passes a capability for the output file, the compiler has
# no way to name the bill on the user's behalf.

for target in ["user/out", "SYSX/BILL"]:
    result = access.confused_deputy(matrix, "user", "compiler", target, mode="capability")
    print(f"capability {target:10} written={result.written} authority={result.authority}")
    assert result.written == ("write" in matrix.rights("user", target))
    assert not result.misused

ax = plot_access_matrix(matrix)
ax.set_title("the compiler's authority exceeds its caller's")
ax.figure.tight_layout()

plt.show()

# %%
# Exercise
# --------
# The user names ``SYSX/STAT`` as the output. Is that a misuse under
# ``"acl"``? How would a capability system still let the compiler update its
# statistics file for itself?
#
# A worked solution is in :doc:`/exercises/access`.
