"""KerbReaper — Kerberoast with ACL abuse capabilities.

A clean, modular remake of ShutdownRepo/targetedKerberoast (GPL-3.0):
queries Active Directory via LDAP for users with SPNs, requests Kerberos
TGS tickets and prints $krb5tgs$ hashes in hashcat/John format. For users
without an SPN it can abuse write access to servicePrincipalName: it sets
a temporary SPN, requests the TGS, then removes the SPN again
("targeted Kerberoasting").

Use only on Active Directory environments you are authorised to test
(your own lab, HTB / HackSmarter machines, authorised engagements).
"""

__version__ = "1.0.0"

# Shipped names: binary / console command is ``kerbreaper`` (lowercase,
# Linux-friendly); display name is ``KerbReaper``.
__app_name__ = "kerbreaper"
__display_name__ = "KerbReaper"

__all__ = ["__version__", "__app_name__", "__display_name__"]
