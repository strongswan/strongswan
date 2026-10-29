/*
 * Copyright (C) 2026 Tobias Brunner
 * Copyright (C) 2008 Martin Willi
 * Copyright (C) 2006-2022 Andreas Steffen
 *
 * Copyright (C) secunet Security Networks AG
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation; either version 2 of the License, or (at your
 * option) any later version.  See <http://www.fsf.org/copyleft/gpl.txt>.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 * for more details.
 */

/**
 * @defgroup crl crl
 * @{ @ingroup certificates
 */

#ifndef CRL_H_
#define CRL_H_

typedef struct crl_t crl_t;
typedef struct crl_revoked_t crl_revoked_t;
typedef enum crl_reason_t crl_reason_t;
typedef enum crl_reason_flag_t crl_reason_flag_t;
typedef struct crl_idp_t crl_idp_t;

#include <library.h>
#include <collections/array.h>
#include <credentials/certificates/certificate.h>

/* <wincrypt.h> comes with CRL_REASON clashing with ours. The same is true for
 * OpenSSL 3.0. Even if the values are identical, we undef them here to use our
 * enum instead of defines. */
#ifdef CRL_REASON_UNSPECIFIED
# undef CRL_REASON_UNSPECIFIED
# undef CRL_REASON_KEY_COMPROMISE
# undef CRL_REASON_CA_COMPROMISE
# undef CRL_REASON_AFFILIATION_CHANGED
# undef CRL_REASON_SUPERSEDED
# undef	CRL_REASON_CESSATION_OF_OPERATION
# undef CRL_REASON_CERTIFICATE_HOLD
# undef CRL_REASON_REMOVE_FROM_CRL
# undef CRL_REASON_PRIVILEGE_WITHDRAWN
# undef CRL_REASON_AA_COMPROMISE
#endif

/**
 * RFC 5280 CRLReason codes
 */
enum crl_reason_t {
	CRL_REASON_UNSPECIFIED				= 0,
	CRL_REASON_KEY_COMPROMISE			= 1,
	CRL_REASON_CA_COMPROMISE			= 2,
	CRL_REASON_AFFILIATION_CHANGED		= 3,
	CRL_REASON_SUPERSEDED				= 4,
	CRL_REASON_CESSATION_OF_OPERATION	= 5,
	CRL_REASON_CERTIFICATE_HOLD			= 6,
	CRL_REASON_REMOVE_FROM_CRL			= 8,
	CRL_REASON_PRIVILEGE_WITHDRAWN		= 9,
	CRL_REASON_AA_COMPROMISE			= 10,
};

/**
 * enum names for crl_reason_t
 */
extern enum_name_t *crl_reason_names;

/**
 * RFC 5280 ReasonFlags codes
 */
enum crl_reason_flag_t {
	CRL_REASON_FLAG_UNUSED					= 0,
	CRL_REASON_FLAG_KEY_COMPROMISE			= 1,
	CRL_REASON_FLAG_CA_COMPROMISE			= 2,
	CRL_REASON_FLAG_AFFILIATION_CHANGED		= 3,
	CRL_REASON_FLAG_SUPERSEDED				= 4,
	CRL_REASON_FLAG_CESSATION_OF_OPERATION	= 5,
	CRL_REASON_FLAG_CERTIFICATE_HOLD		= 6,
	CRL_REASON_FLAG_PRIVILEGE_WITHDRAWN		= 7,
	CRL_REASON_FLAG_AA_COMPROMISE			= 8,
	CRL_REASON_FLAG_MAX,
};

/**
 * enum names for crl_reason_flag_t
 */
extern enum_name_t *crl_reason_flag_names;

/**
 * Entry for a revoked certificate
 */
struct crl_revoked_t {

	/**
	 * Serial of the revoked certificate
	 */
	chunk_t serial;

	/**
	 * Date of revocation
	 */
	time_t date;

	/**
	 * Reason for revocation
	 */
	crl_reason_t reason;
};

/**
 * Issuing Distribution Point (IDP) CRL extension.
 */
struct crl_idp_t {

	/**
	 * CRL covers only certain types of certificates
	 */
	enum {
		CRL_IDP_ALL_CERTS,
		CRL_IDP_ONLY_USER_CERTS,
		CRL_IDP_ONLY_CA_CERTS,
		CRL_IDP_ONLY_ATTR_CERTS,
	} only_certs;

	/**
	 * ReasonFlags bit mask (bit i = reason i), 0 if absent. Be aware that
	 * these flags don't exactly match CRLReason (crl_reason_t), see
	 * crl_reason_flag_t for details.
	 */
	uint16_t only_reasons;

	/**
	 * CRL is an indirect CRL
	 */
	bool indirect;

	/**
	 * URIs of the distribution point (fullName), char*
	 */
	array_t *uris;

	/**
	 * DER encoding of the issuingDistributionPoint extension data, used to
	 * check if two CRLs have the scope (RFC 5280 requires identical encoding
	 * in CRLs and delta CRLs)
	 */
	chunk_t encoding;
};

/**
 * X509 certificate revocation list (CRL) interface definition.
 */
struct crl_t {

	/**
	 * Implements (parts of) the certificate_t interface
	 */
	certificate_t certificate;

	/**
	 * Get the CRL serial number.
	 *
	 * @return			chunk pointing to internal crlNumber
	 */
	chunk_t (*get_serial)(crl_t *this);

	/**
	 * Get the the authorityKeyIdentifier.
	 *
	 * @return			authKeyIdentifier chunk, point to internal data
	 */
	chunk_t (*get_authKeyIdentifier)(crl_t *this);

	/**
	 * Get the issuingDistributionPoint (IDP) extension.
	 *
	 * @return			IDP extension, NULL if not present
	 */
	const crl_idp_t *(*get_issuingDistributionPoint)(crl_t *this);

	/**
	 * Is this CRL a delta CRL?
	 *
	 * @param base_crl	gets to baseCrlNumber, if this is a delta CRL
	 * @return			TRUE if delta CRL
	 */
	bool (*is_delta_crl)(crl_t *this, chunk_t *base_crl);

	/**
	 * Create an enumerator over Freshest CRL distribution points and issuers.
	 *
	 * @return			enumerator over x509_cdp_t
	 */
	enumerator_t* (*create_delta_crl_uri_enumerator)(crl_t *this);

	/**
	 * Create an enumerator over all revoked certificates.
	 *
	 * The enumerator takes 3 pointer arguments:
	 * chunk_t serial, time_t revocation_date, crl_reason_t reason
	 *
	 * @return			enumerator over revoked certificates.
	 */
	enumerator_t* (*create_enumerator)(crl_t *this);
};

/**
 * Generic check if a given CRL is newer than another.
 *
 * @param crl			CRL
 * @param other			CRL to compare to
 * @return				TRUE if this newer than other
 */
bool crl_is_newer(crl_t *crl, crl_t *other);

/**
 * Check if two CRLs cover the same scope regarding the IDP extension.
 *
 * This is used to determine if two CRLs can be cached/replaced alongside
 * each other and if a delta CRL belongs to a base CRL.
 *
 * @param a				CRL
 * @param b				CRL to compare to
 * @return				TRUE if both CRLs have the same scope
 */
bool crl_same_scope(crl_t *a, crl_t *b);

/**
 * Check if a crl_idp_t is empty (and therefore invalid).
 *
 * @param idp			IDP to check
 * @return				TRUE if IDP is non-NULL but empty
 */
bool crl_idp_is_empty(const crl_idp_t *idp);

/**
 * Destroy a crl_idp_t instance.
 *
 * @param this			IDP to destroy
 */
void crl_idp_destroy(crl_idp_t *this);

/**
 * Clone a crl_idp_t instance.
 *
 * @param idp			IDP to clone
 * @return				cloned IDP
 */
crl_idp_t *crl_idp_clone(const crl_idp_t *idp);

#endif /** CRL_H_ @}*/
