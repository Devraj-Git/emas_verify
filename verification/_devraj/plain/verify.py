# *-* coding: utf-8 *-*
from ..._devraj import verifier


def verify(datas, datau, certs=None, systemCertsPath=None, intermediates=None):
    return verifier.verify(datas, datau, certs, systemCertsPath=None,
                           intermediateCerts=intermediates)
