"""LDAP / Kerberos-login helpers.

Modular rewrite of the corresponding logic from the original single-file
tool. Behaviour preserved:

* :func:`get_machine_name` — anonymous SMB login to learn the DC's
  NetBIOS name (needed for Kerberos ``ldap/<host>`` SPN).
* :func:`ldap3_kerberos_login` — GSS-SPNEGO bind using a TGT/TGS from
  the ``KRB5CCNAME`` ccache, or a freshly requested TGT (password, hash
  or AES key).
* :func:`init_ldap_connection` / :func:`init_ldap_session` — LDAP on
  port 389, or LDAPS on 636 with TLSv1.2, falling back to TLSv1.
* :func:`get_users_and_SPNs` — search for enabled person objects and
  return ``{sAMAccountName: {"dn": ..., "spns": [...]}}``.

Unlike the original, these functions take their parameters explicitly
instead of reading a global ``args`` object, so they are testable and
reusable. The one deliberate fix: users without an SPN now get
``"spns": []`` instead of a missing key, so the main loop can tell
"has SPN" from "no SPN" without a ``KeyError``.
"""

import os
import ssl

import ldap3
from binascii import unhexlify

from .logger import logger


def get_machine_name(dc_ip, domain):
    """Return the DC's NetBIOS/server name via an anonymous SMB login."""
    from impacket.smbconnection import SMBConnection

    if dc_ip is not None:
        conn = SMBConnection(dc_ip, dc_ip)
    else:
        conn = SMBConnection(domain, domain)
    try:
        conn.login('', '')
    except Exception:
        if conn.getServerName() == '':
            raise Exception('Error while anonymous logging into %s' % domain)
    else:
        conn.logoff()
    return conn.getServerName()


def ldap3_kerberos_login(connection, target, user, password, domain='',
                         lmhash='', nthash='', aes_key='', kdcHost=None,
                         TGT=None, TGS=None, useCache=True):
    """Bind an ldap3 connection with Kerberos (GSS-SPNEGO).

    Logins explicitly using Kerberos; hashes are used if RC4_HMAC is
    supported. Returns True, raises an Exception on error.
    """
    from pyasn1.codec.ber import encoder, decoder
    from pyasn1.type.univ import noValue
    from impacket.krb5.ccache import CCache
    from impacket.krb5.asn1 import AP_REQ, Authenticator, TGS_REP, seq_set
    from impacket.krb5.kerberosv5 import getKerberosTGT, getKerberosTGS
    from impacket.krb5 import constants
    from impacket.krb5.types import Principal, KerberosTime, Ticket
    from impacket.spnego import SPNEGO_NegTokenInit, TypesMech
    import datetime

    if lmhash != '' or nthash != '':
        if len(lmhash) % 2:
            lmhash = '0' + lmhash
        if len(nthash) % 2:
            nthash = '0' + nthash
        try:  # just in case they were converted already
            lmhash = unhexlify(lmhash)
            nthash = unhexlify(nthash)
        except TypeError:
            pass

    if user is None:
        user = ""

    if TGT is not None or TGS is not None or aes_key is not None:
        useCache = False

    if useCache:
        try:
            ccache = CCache.loadFile(os.getenv('KRB5CCNAME'))
        except Exception:
            pass
        else:
            # Retrieve domain information from CCache file if needed.
            if domain == '':
                domain = ccache.principal.realm['data'].decode('utf-8')
                logger.debug('Domain retrieved from CCache: %s' % domain)

            logger.debug('Using Kerberos Cache: %s' % os.getenv('KRB5CCNAME'))

            principal = 'ldap/%s@%s' % (target.upper(), domain.upper())
            creds = ccache.getCredential(principal)

            if creds is None:
                # Let's try for the TGT and go from there.
                principal = 'krbtgt/%s@%s' % (domain.upper(), domain.upper())
                creds = ccache.getCredential(principal)
                if creds is not None:
                    TGT = creds.toTGT()
                    logger.debug('Using TGT from cache')
                else:
                    logger.debug('No valid credentials found in cache')
            else:
                TGS = creds.toTGS(principal)
                logger.debug('Using TGS from cache')

            # Retrieve user information from CCache file if needed.
            if user == '' and creds is not None:
                user = creds['client'].prettyPrint().split(b'@')[0].decode('utf-8')
                logger.debug('Username retrieved from CCache: %s' % user)
            elif user == '' and len(ccache.principal.components) > 0:
                user = ccache.principal.components[0]['data'].decode('utf-8')
                logger.debug('Username retrieved from CCache: %s' % user)

    # First of all, we need to get a TGT for the user.
    userName = Principal(user, type=constants.PrincipalNameType.NT_PRINCIPAL.value)

    if TGT is None:
        if TGS is None:
            tgt, cipher, oldSessionKey, sessionKey = getKerberosTGT(
                userName, password, domain, lmhash, nthash, aes_key, kdcHost)
    else:
        tgt = TGT['KDC_REP']
        cipher = TGT['cipher']
        sessionKey = TGT['sessionKey']

    if TGS is None:
        serverName = Principal('ldap/%s' % target,
                               type=constants.PrincipalNameType.NT_SRV_INST.value)
        tgs, cipher, oldSessionKey, sessionKey = getKerberosTGS(
            serverName, domain, kdcHost, tgt, cipher, sessionKey)
    else:
        tgs = TGS['KDC_REP']
        cipher = TGS['cipher']
        sessionKey = TGS['sessionKey']

    # Build a NegTokenInit with a Kerberos AP_REQ.
    blob = SPNEGO_NegTokenInit()
    blob['MechTypes'] = [TypesMech['MS KRB5 - Microsoft Kerberos 5']]

    # Extract the ticket from the TGS.
    tgs = decoder.decode(tgs, asn1Spec=TGS_REP())[0]
    ticket = Ticket()
    ticket.from_asn1(tgs['ticket'])

    apReq = AP_REQ()
    apReq['pvno'] = 5
    apReq['msg-type'] = int(constants.ApplicationTagNumbers.AP_REQ.value)
    apReq['ap-options'] = constants.encodeFlags([])
    seq_set(apReq, 'ticket', ticket.to_asn1)

    authenticator = Authenticator()
    authenticator['authenticator-vno'] = 5
    authenticator['crealm'] = domain
    seq_set(authenticator, 'cname', userName.components_to_asn1)
    now = datetime.datetime.now(datetime.timezone.utc)
    authenticator['cusec'] = now.microsecond
    authenticator['ctime'] = KerberosTime.to_asn1(now)
    encodedAuthenticator = encoder.encode(authenticator)

    # Key Usage 11 — AP-REQ Authenticator, encrypted with the
    # application session key (Section 5.5.1).
    encryptedEncodedAuthenticator = cipher.encrypt(sessionKey, 11, encodedAuthenticator, None)
    apReq['authenticator'] = noValue
    apReq['authenticator']['etype'] = cipher.enctype
    apReq['authenticator']['cipher'] = encryptedEncodedAuthenticator

    blob['MechToken'] = encoder.encode(apReq)

    request = ldap3.operation.bind.bind_operation(
        connection.version, ldap3.SASL, user, None, 'GSS-SPNEGO', blob.getData())

    if connection.closed:  # try to open connection if closed
        connection.open(read_server_info=False)

    connection.sasl_in_progress = True
    response = connection.post_send_single_response(
        connection.send('bindRequest', request, None))
    connection.sasl_in_progress = False

    if response[0]['result'] != 0:
        raise Exception(response)

    connection.bound = True
    return True


def init_ldap_connection(target, tls_version, use_kerberos, domain, username,
                         password, lmhash="", nthash="", dc_ip=None, aes_key=None):
    """Open one LDAP(S) connection and bind (Kerberos, NTLM hash or password)."""
    user = '%s\\%s' % (domain, username)
    connect_to = target
    if dc_ip is not None:
        connect_to = dc_ip

    if tls_version is not None:
        use_ssl = True
        port = 636
        tls = ldap3.Tls(validate=ssl.CERT_NONE, version=tls_version)
    else:
        use_ssl = False
        port = 389
        tls = None

    ldap_server = ldap3.Server(connect_to, get_info=ldap3.ALL, port=port,
                               use_ssl=use_ssl, tls=tls)

    if use_kerberos:
        ldap_session = ldap3.Connection(ldap_server)
        ldap_session.bind()
        ldap3_kerberos_login(ldap_session, target, username, password, domain,
                             lmhash, nthash, aes_key, kdcHost=dc_ip)
    elif lmhash != "" and nthash != "":
        ldap_session = ldap3.Connection(
            ldap_server, user=user, password=lmhash + ":" + nthash,
            authentication=ldap3.NTLM, auto_bind=True)
    else:
        ldap_session = ldap3.Connection(
            ldap_server, user=user, password=password,
            authentication=ldap3.NTLM, auto_bind=True)

    return ldap_server, ldap_session


def init_ldap_session(use_kerberos, use_ldaps, dc_ip, dc_host, domain,
                      username, password, lmhash, nthash, aes_key=None):
    """Pick the LDAP target host, then connect (LDAPS tries TLSv1.2, then TLSv1)."""
    if use_kerberos and not dc_host:
        target = get_machine_name(dc_ip, domain)
    elif use_kerberos:
        target = dc_host
    elif dc_ip is not None:
        target = dc_ip
    else:
        target = domain

    if use_ldaps is True:
        try:
            return init_ldap_connection(target, ssl.PROTOCOL_TLSv1_2, use_kerberos,
                                        domain, username, password, lmhash, nthash,
                                        dc_ip=dc_ip, aes_key=aes_key)
        except ldap3.core.exceptions.LDAPSocketOpenError:
            return init_ldap_connection(target, ssl.PROTOCOL_TLSv1, use_kerberos,
                                        domain, username, password, lmhash, nthash,
                                        dc_ip=dc_ip, aes_key=aes_key)
    return init_ldap_connection(target, None, use_kerberos, domain, username,
                                password, lmhash, nthash, dc_ip=dc_ip, aes_key=aes_key)


def get_users_and_SPNs(ldap_session, domain, usernames=None):
    """Return ``{sAMAccountName: {"dn": ..., "spns": [...]}}`` for enabled users.

    Filter: ``objectCategory=person`` and not disabled
    (``userAccountControl:1.2.840.113556.1.4.803:=2``). When ``usernames``
    is given, only those accounts are returned.
    """
    if domain is None or "." not in domain:
        logger.error("FQDN Domain is needed to fetch domain information from LDAP")
        raise SystemExit(0)

    domain_dn = ",".join(["DC=" + part for part in domain.split(".")])

    search_filter = "(&"
    search_filter += "(objectCategory=person)"
    search_filter += "(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
    if usernames is not None:
        search_filter += '(|' + ''.join(
            ["(sAMAccountName:=%s)" % u for u in usernames]) + ')'
    search_filter += ')'

    attributes = ["samAccountName", "servicePrincipalName", "distinguishedName"]

    try:
        ldap_session.search(search_base=domain_dn, search_filter=search_filter,
                            attributes=attributes, size_limit=100000)
    except Exception as e:
        if 'sizeLimitExceeded' in str(e):
            logger.debug('sizeLimitExceeded exception caught, giving up and '
                         'processing the data received')
            # We reached the sizeLimit, process the answers we have already
            # and that's it. Until we implement paged queries.
            pass
        else:
            raise

    users = {}
    for item in ldap_session.response:
        if "attributes" not in item:
            continue
        attrs = item["attributes"]
        if "sAMAccountName" not in attrs:
            continue
        sAMAccountName = attrs["sAMAccountName"]
        # With Kerberos auth results come back as a list, with NTLM as str.
        if isinstance(sAMAccountName, list):
            sAMAccountName = sAMAccountName[0]
        users[sAMAccountName] = {"dn": attrs.get("distinguishedName"), "spns": []}
        if "servicePrincipalName" in attrs:
            users[sAMAccountName]["spns"] = attrs["servicePrincipalName"]
    return users
