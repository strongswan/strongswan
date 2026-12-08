/*
 * Copyright (C) 2015-2026 Tobias Brunner
 * Copyright (C) 2010 Martin Willi
 * Copyright (C) 2009-2022 Andreas Steffen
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

#include <time.h>

#include "revocation_validator.h"

#include <utils/debug.h>
#include <credentials/certificates/x509.h>
#include <credentials/certificates/crl.h>
#include <credentials/certificates/ocsp_response.h>
#include <credentials/sets/ocsp_response_wrapper.h>
#include <selectors/traffic_selector.h>
#include <threading/spinlock.h>

#include "revocation_fetcher.h"

typedef struct private_revocation_validator_t private_revocation_validator_t;

/**
 * Private data of an revocation_validator_t object.
 */
struct private_revocation_validator_t {

	/**
	 * Public revocation_validator_t interface.
	 */
	revocation_validator_t public;

	/**
	 * Fetch helper for CRL/OCSP.
	 */
	revocation_fetcher_t *fetcher;

	/**
	 * Enable OCSP validation
	 */
	bool enable_ocsp;

	/**
	 * Enable CRL validation
	 */
	bool enable_crl;

	/**
	 * Lock to access flags
	 */
	spinlock_t *lock;
};

/**
 * State of the current validation.
 */
typedef struct {

	/**
	 * Current verdict for the certificate.
	 */
	cert_validation_t valid;

	/**
	 * Whether the verdict is based on stale CRL/OCSP information.
	 */
	bool stale;

} validation_state_t;

/**
 * Create/initialize a validation state
 */
static inline validation_state_t init_state(cert_validation_t valid, bool stale)
{
	return (validation_state_t){ valid, stale };
}

/**
 * Check if we have reached a final validation state (i.e. no further CRLs or
 * OCSP responses have to be fetched).  However, unless the certificate is
 * revoked, all local CRLs/OCSP responses have to be checked to avoid that the
 * latest result is not overshadowed by a still valid cached CRL/OCSP response.
 * For CRLs this has to be done for each scope.
 */
static bool is_state_final(const validation_state_t *state)
{
	return state->valid == VALIDATION_REVOKED ||
			(!state->stale && (state->valid == VALIDATION_GOOD ||
				state->valid == VALIDATION_ON_HOLD));
}

/**
 * Verify OCSP response signature
 */
static bool verify_ocsp_sig(certificate_t *subject, certificate_t *issuer,
							bool cached)
{
	if (lib->credmgr->issued_by(lib->credmgr, subject, issuer, NULL))
	{
		if (!cached)
		{
			DBG1(DBG_CFG, "  ocsp response correctly signed by \"%Y\"",
				 issuer->get_subject(issuer));
		}
		return TRUE;
	}
	DBG1(DBG_CFG, "OCSP response verification failed, invalid signature");
	return FALSE;
}

/**
 * check the signature of an OCSP response
 */
static bool verify_ocsp(ocsp_response_t *response, certificate_t *ca,
						bool cached)
{
	certificate_t *issuer, *subject;
	identification_t *responder;
	ocsp_response_wrapper_t *wrapper;
	enumerator_t *enumerator;
	x509_t *x509;
	bool verified = FALSE, found = FALSE;

	wrapper = ocsp_response_wrapper_create((ocsp_response_t*)response);
	lib->credmgr->add_local_set(lib->credmgr, &wrapper->set, FALSE);

	subject = &response->certificate;
	responder = subject->get_issuer(subject);

	/* check OCSP response using CA or directly delegated OCSP signer */
	enumerator = lib->credmgr->create_cert_enumerator(lib->credmgr, CERT_X509,
													KEY_ANY, responder, FALSE);
	while (enumerator->enumerate(enumerator, &issuer))
	{
		x509 = (x509_t*)issuer;
		if (!issuer->get_validity(issuer, NULL, NULL, NULL))
		{	/* OCSP signer currently invalid */
			continue;
		}
		if (!ca->equals(ca, issuer))
		{	/* delegated OCSP signer? */
			if (!lib->credmgr->issued_by(lib->credmgr, issuer, ca, NULL))
			{	/* OCSP response not signed by CA, nor delegated OCSP signer */
				continue;
			}
			if (!(x509->get_flags(x509) & X509_OCSP_SIGNER))
			{	/* delegated OCSP signer does not have OCSP signer flag */
				continue;
			}
		}
		found = TRUE;
		verified = verify_ocsp_sig(subject, issuer, cached);
		if (verified)
		{
			break;
		}
	}
	enumerator->destroy(enumerator);

	if (!verified)
	{
		/* as fallback, use any locally installed OCSP signer certificate */
		enumerator = lib->credmgr->create_cert_enumerator(lib->credmgr,
										CERT_X509, KEY_ANY, responder, TRUE);
		while (enumerator->enumerate(enumerator, &issuer))
		{
			x509 = (x509_t*)issuer;
			/* while issued_by() accepts both OCSP signer or CA basic
			 * constraint flags to verify OCSP responses, unrelated but trusted
			 * OCSP signers must explicitly have the OCSP signer flag set. */
			if ((x509->get_flags(x509) & X509_OCSP_SIGNER) &&
				issuer->get_validity(issuer, NULL, NULL, NULL))
			{
				found = TRUE;
				verified = verify_ocsp_sig(subject, issuer, cached);
				if (verified)
				{
					break;
				}
			}
		}
		enumerator->destroy(enumerator);
	}

	lib->credmgr->remove_local_set(lib->credmgr, &wrapper->set);
	wrapper->destroy(wrapper);

	if (!found && !cached)
	{
		DBG1(DBG_CFG, "ocsp response verification failed, "
			 "no signer certificate '%Y' found", responder);
	}
	return verified;
}

/**
 * Get the better of two OCSP responses, and check for usable OCSP info
 */
static certificate_t *get_better_ocsp(certificate_t *cand, certificate_t *best,
									  x509_t *subject, x509_t *issuer,
									  validation_state_t *state, bool cached)
{
	ocsp_response_t *response;
	time_t revocation, this_update, next_update, valid_until;
	cert_validation_t status;
	crl_reason_t reason;

	response = (ocsp_response_t*)cand;

	/* check if response contains our certificate before checking signature */
	status = response->get_status(response, subject, issuer, &revocation,
								  &reason, &this_update, &next_update);
	switch (status)
	{
		case VALIDATION_REVOKED:
		case VALIDATION_GOOD:
			/* handle these only after comparing the time */
			break;
		default:
		case VALIDATION_FAILED:
			/* candidate unusable, does not contain our cert */
			if (!cached)
			{
				DBG1(DBG_CFG, "  ocsp response contains no status on our "
					 "certificate");
			}
			cand->destroy(cand);
			return best;
	}

	/* check ocsp signature */
	if (!verify_ocsp(response, &issuer->interface, cached))
	{
		cand->destroy(cand);
		return best;
	}

	/* dismiss result if we found a newer response covering our certificate */
	if (best && !certificate_is_newer(cand, best))
	{
		cand->destroy(cand);
		return best;
	}

	DESTROY_IF(best);
	best = cand;
	if (best->get_validity(best, NULL, NULL, &valid_until))
	{
		DBG1(DBG_CFG, "  ocsp response is valid: until %T",
						 &valid_until, FALSE);
		*state = init_state(VALIDATION_GOOD, FALSE);
		if (!cached)
		{	/* cache non-stale only, stale certs get refetched */
			lib->credmgr->cache_cert(lib->credmgr, best);
		}
	}
	else
	{
		DBG1(DBG_CFG, "  ocsp response is stale: since %T",
						 &valid_until, FALSE);
		*state = init_state(VALIDATION_STALE, TRUE);
	}

	/* revoked always counts, even if the response is stale */
	if (status == VALIDATION_REVOKED)
	{
		DBG1(DBG_CFG, "certificate was revoked on %T, reason: %N",
					  &revocation, TRUE, crl_reason_names, reason);
		if (reason == CRL_REASON_CERTIFICATE_HOLD)
		{
			state->valid = VALIDATION_ON_HOLD;
		}
		else
		{
			state->valid = VALIDATION_REVOKED;
		}
	}
	return best;
}

/**
 * validate a x509 certificate using OCSP
 */
static cert_validation_t check_ocsp(private_revocation_validator_t *this,
									x509_t *subject, x509_t *issuer,
									auth_cfg_t *auth, certificate_t **response)
{
	enumerator_t *enumerator;
	validation_state_t state = init_state(VALIDATION_SKIPPED, FALSE);
	certificate_t *best = NULL, *current;
	identification_t *keyid = NULL;
	public_key_t *public;
	chunk_t chunk;
	char *uri = NULL;

	/** lookup cache for valid OCSP responses */
	enumerator = lib->credmgr->create_cert_enumerator(lib->credmgr,
								CERT_X509_OCSP_RESPONSE, KEY_ANY, NULL, FALSE);
	while (enumerator->enumerate(enumerator, &current))
	{
		current->get_ref(current);
		best = get_better_ocsp(current, best, subject, issuer, &state, TRUE);
		if (best && state.valid == VALIDATION_REVOKED)
		{	/* revoked certificates can't get unrevoked */
			break;
		}
	}
	enumerator->destroy(enumerator);
	if (best && is_state_final(&state))
	{
		DBG1(DBG_CFG, "  using cached ocsp response");
	}

	/* derive the authorityKeyIdentifier from the issuer's public key */
	current = &issuer->interface;
	public = current->get_public_key(current);
	if (public && public->get_fingerprint(public, KEYID_PUBKEY_SHA1, &chunk))
	{
		keyid = identification_create_from_encoding(ID_KEY_ID, chunk);
	}
	/** fetch from configured OCSP responder URLs */
	if (keyid && !is_state_final(&state))
	{
		enumerator = lib->credmgr->create_cdp_enumerator(lib->credmgr,
											CERT_X509_OCSP_RESPONSE, keyid);
		while (enumerator->enumerate(enumerator, &uri))
		{
			current = this->fetcher->fetch_ocsp(this->fetcher, uri,
												&subject->interface,
												&issuer->interface);
			if (current)
			{
				best = get_better_ocsp(current, best, subject, issuer,
									   &state, FALSE);
				if (best == current && is_state_final(&state))
				{
					break;
				}
			}
		}
		enumerator->destroy(enumerator);
	}
	DESTROY_IF(public);
	DESTROY_IF(keyid);

	/* fallback to URL fetching from subject certificate's URIs */
	if (!is_state_final(&state))
	{
		enumerator = subject->create_ocsp_uri_enumerator(subject);
		while (enumerator->enumerate(enumerator, &uri))
		{
			current = this->fetcher->fetch_ocsp(this->fetcher, uri,
												&subject->interface,
												&issuer->interface);
			if (current)
			{
				best = get_better_ocsp(current, best, subject, issuer,
									   &state, FALSE);
				if (best == current && is_state_final(&state))
				{
					break;
				}
			}
		}
		enumerator->destroy(enumerator);
	}
	/* an uri was found, but no result. switch validation state to failed */
	if (state.valid == VALIDATION_SKIPPED && uri)
	{
		state.valid = VALIDATION_FAILED;
	}
	auth->add(auth, AUTH_RULE_OCSP_VALIDATION, state.valid);
	if (state.valid == VALIDATION_GOOD)
	{	/* successful OCSP check fulfills also CRL constraint */
		auth->add(auth, AUTH_RULE_CRL_VALIDATION, VALIDATION_GOOD);
	}

	if (response)
	{
		*response = best;
	}
	else
	{
		DESTROY_IF(best);
	}
	return state.valid;
}

/**
 * check the signature of an CRL
 */
static bool verify_crl(certificate_t *crl)
{
	certificate_t *issuer;
	enumerator_t *enumerator;
	bool verified = FALSE;

	enumerator = lib->credmgr->create_trusted_enumerator(lib->credmgr,
										KEY_ANY, crl->get_issuer(crl), FALSE);
	while (enumerator->enumerate(enumerator, &issuer, NULL))
	{
		if (lib->credmgr->issued_by(lib->credmgr, crl, issuer, NULL))
		{
			DBG1(DBG_CFG, "  crl correctly signed by \"%Y\"",
						   issuer->get_subject(issuer));
			verified = TRUE;
			break;
		}
	}
	enumerator->destroy(enumerator);

	return verified;
}

/**
 * Report the given CRL's validity and cache it if valid and requested
 */
static bool is_crl_valid(certificate_t *crl, time_t now, bool cache)
{
	time_t valid_until;

	if (crl->get_validity(crl, &now, NULL, &valid_until))
	{
		DBG1(DBG_CFG, "  crl is valid: until %T", &valid_until, FALSE);
		if (cache)
		{
			lib->credmgr->cache_cert(lib->credmgr, crl);
		}
		return TRUE;
	}
	DBG1(DBG_CFG, "  crl is stale: since %T", &valid_until, FALSE);
	return FALSE;
}

/**
 * Check if the CRL should be used yet
 */
static bool is_crl_not_valid_yet(certificate_t *crl, time_t now)
{
	time_t this_update;

	if (!crl->get_validity(crl, &now, &this_update, NULL))
	{
		if (this_update > now)
		{
			DBG1(DBG_CFG, "  crl is not valid: until %T", &this_update, FALSE);
			return TRUE;
		}
		/* we accept stale CRLs */
	}
	return FALSE;
}

/**
 * Check if a CRL is usable (correctly signed and not dated in the future)
 */
static bool crl_usable(certificate_t *crl, time_t now)
{
	/* check CRL signature */
	if (!verify_crl(crl))
	{
		DBG1(DBG_CFG, "crl verification failed");
		return FALSE;
	}
	return !is_crl_not_valid_yet(crl, now);
}

/**
 * A distribution point (URI) and the issuers it applies to.  Does not store
 * cloned objects but references existing objects.
 */
typedef struct {

	/**
	 * Distribution point URI
	 */
	char *uri;

	/**
	 * List of Issuers for which URI applies (identification_t*).
	 */
	array_t *issuers;

} crl_dp_t;

/**
 * Destroy a CRL distribution point.
 */
CALLBACK(crl_dp_destroy, void,
	crl_dp_t *dp, int idx, void *unused)
{
	array_destroy(dp->issuers);
	free(dp);
}

/**
 * Add the given issuer identity to the array if not present yet and return the
 * existing or added entry.
 */
static identification_t *add_issuer(array_t *issuers, identification_t *id)
{
	identification_t *current;
	int i;

	for (i = 0; i < array_count(issuers); i++)
	{
		array_get(issuers, i, &current);
		if (id->equals(id, current))
		{
			return current;
		}
	}
	array_insert(issuers, ARRAY_TAIL, id);
	return id;
}

/**
 * Find or create the distribution point entry for the given URI.
 */
static crl_dp_t *get_crl_dp(array_t *dps, char *uri)
{
	crl_dp_t *dp;
	int i;

	for (i = 0; i < array_count(dps); i++)
	{
		array_get(dps, i, &dp);
		if (streq(uri, dp->uri))
		{
			return dp;
		}
	}
	INIT(dp,
		.uri = uri,
		.issuers = array_create(0, 1),
	);
	array_insert(dps, ARRAY_TAIL, dp);
	return dp;
}

/**
 * Collect CRL issuers and distribution points from the given subject
 * certificate's CDPs.  The subject certificate's issuer is always added.
 */
static void collect_issuers_and_dps(identification_t *issuer_id,
									x509_t *subject, array_t *issuers,
									array_t *dps)
{
	enumerator_t *cdps;
	x509_cdp_t *cdp;
	crl_dp_t *dp;
	identification_t *id;

	array_insert(issuers, ARRAY_TAIL, issuer_id);

	cdps = subject->create_crl_uri_enumerator(subject);
	while (cdps->enumerate(cdps, &cdp))
	{
		/* the CRL may be issued by a designated CRL issuer */
		id = add_issuer(issuers, cdp->issuer ?: issuer_id);

		if (cdp->uri)
		{
			dp = get_crl_dp(dps, cdp->uri);
			add_issuer(dp->issuers, id);
		}
	}
	cdps->destroy(cdps);
}

/**
 * Check if the given distribution point applies to the given issuer.
 */
static bool dp_applies(crl_dp_t *dp, identification_t *issuer)
{
	identification_t *id;
	int i;

	for (i = 0; i < array_count(dp->issuers); i++)
	{
		array_get(dp->issuers, i, &id);
		if (id->equals(id, issuer))
		{
			return TRUE;
		}
	}
	return FALSE;
}


/**
 * Check if the IDP distribution point of a CRL covers one of the given
 * distribution points (issuer/URIs) of a certificate.
 */
static bool idp_covers_dp(const crl_idp_t *idp, identification_t *issuer,
						  array_t *dps)
{
	crl_dp_t *dp;
	char *uri;
	int i, j;

	if (!array_count(idp->uris))
	{
		return TRUE;
	}
	for (i = 0; i < array_count(idp->uris); i++)
	{
		array_get(idp->uris, i, &uri);
		for (j = 0; j < array_count(dps); j++)
		{
			array_get(dps, j, &dp);
			if (streq(uri, dp->uri) && dp_applies(dp, issuer))
			{
				return TRUE;
			}
		}
	}
	return FALSE;
}

/**
 * Determine whether a CRL applies to the given subject certificate.  CRLs that
 * have an IDP only cover certificates within their scope, i.e. a certain class
 * of certificates, optionally restricted to DPs (issuer/URIs).
 */
static bool crl_applies(crl_t *crl, x509_t *subject, identification_t *issuer,
						array_t *dps)
{
	const crl_idp_t *idp;

	idp = crl->get_issuingDistributionPoint(crl);
	if (!idp)
	{
		return TRUE;
	}
	/* we currently don't handle CRLs with reason flags whose use the RFC
	 * discourages, likewise for CRLs for attribute certificates that don't
	 * apply here anyway.  we apply indirect CRLs, but since we currently don't
	 * support the certificateIssuer extension, we might consider an unrelated
	 * certificate revoked */
	if (idp->only_reasons || idp->only_certs == CRL_IDP_ONLY_ATTR_CERTS)
	{
		return FALSE;
	}
	if (subject->get_flags(subject) & X509_CA)
	{
		if (idp->only_certs == CRL_IDP_ONLY_USER_CERTS)
		{
			return FALSE;
		}
	}
	else if (idp->only_certs == CRL_IDP_ONLY_CA_CERTS)
	{
		return FALSE;
	}
	return idp_covers_dp(idp, issuer, dps);
}

/**
 * State of the CRLs for a single scope (CRL issuer and IDP)
 */
typedef struct {

	/**
	 * Newest base CRL for this scope.
	 */
	certificate_t *base;

	/**
	 * State derived from the CRLs in this scope.
	 */
	validation_state_t state;

} crl_scope_t;

/**
 * Destroy a CRL scope state
 */
CALLBACK(crl_scope_destroy, void,
	crl_scope_t *scope, int idx, void *unused)
{
	DESTROY_IF(scope->base);
	free(scope);
}

/**
 * Check if two CRLs have the same scope, i.e. are issued by the same CRL
 * issuer and cover the same distribution point/certs
 */
static bool check_crl_scope(crl_t *a, crl_t *b)
{
	certificate_t *ca = (certificate_t*)a, *cb = (certificate_t*)b;
	identification_t *issuer = ca->get_issuer(ca);

	return issuer->equals(issuer, cb->get_issuer(cb)) &&
		   crl_same_scope(a, b);
}

/**
 * Find or create the state for the scope of the given CRL.
 */
static crl_scope_t *get_crl_scope(array_t *scopes, crl_t *crl)
{
	crl_scope_t *scope, *found = NULL;
	int i;

	for (i = 0; i < array_count(scopes); i++)
	{
		array_get(scopes, i, &scope);
		if (check_crl_scope(crl, (crl_t*)scope->base))
		{
			found = scope;
			break;
		}
	}
	if (!found)
	{
		INIT(found,
			.state = {
				.valid = VALIDATION_SKIPPED,
			},
		);
		array_insert(scopes, ARRAY_TAIL, found);
	}
	return found;
}

/**
 * Check if any scope has provided evidence the certificate is revoked.
 */
static bool scopes_revoked(array_t *scopes)
{
	crl_scope_t *scope;
	int i;

	for (i = 0; i < array_count(scopes); i++)
	{
		array_get(scopes, i, &scope);
		if (scope->state.valid == VALIDATION_REVOKED)
		{
			return TRUE;
		}
	}
	return FALSE;
}

/**
 * Check if the verdicts of all scopes are final, i.e. no further CRLs have to
 * be fetched.
 */
static bool scopes_final(array_t *scopes)
{
	crl_scope_t *scope;
	bool any_non_final = FALSE;
	int i;

	if (!array_count(scopes))
	{
		return FALSE;
	}
	for (i = 0; i < array_count(scopes); i++)
	{
		array_get(scopes, i, &scope);
		if (scope->state.valid == VALIDATION_REVOKED)
		{	/* revocation is a final verdict in any scope */
			return TRUE;
		}
		if (!is_state_final(&scope->state))
		{
			any_non_final = TRUE;
		}
	}
	return !any_non_final;
}

/**
 * Combine the verdicts of all scopes.
 */
static cert_validation_t combine_scopes(array_t *scopes)
{
	crl_scope_t *scope;
	cert_validation_t valid = VALIDATION_SKIPPED;
	int i;

	for (i = 0; i < array_count(scopes); i++)
	{
		array_get(scopes, i, &scope);
		switch (scope->state.valid)
		{
			case VALIDATION_REVOKED:
				return VALIDATION_REVOKED;
			case VALIDATION_ON_HOLD:
				valid = VALIDATION_ON_HOLD;
				break;
			case VALIDATION_GOOD:
				if (valid == VALIDATION_SKIPPED || valid == VALIDATION_STALE)
				{
					valid = VALIDATION_GOOD;
				}
				break;
			case VALIDATION_STALE:
				if (valid == VALIDATION_SKIPPED)
				{
					valid = VALIDATION_STALE;
				}
				break;
			default:
				break;
		}
	}
	return valid;
}

/**
 * Search an entry for the given subject certificate in the given CRL.
 * Returns the reason code and timestamp if found.
 */
static bool find_revocation(crl_t *crl, x509_t *subject, crl_reason_t *reason,
							time_t *date)
{
	enumerator_t *enumerator;
	chunk_t subject_serial, serial;
	time_t revocation;
	crl_reason_t r;
	bool found = FALSE;

	subject_serial = subject->get_serial(subject);
	enumerator = crl->create_enumerator(crl);
	while (enumerator->enumerate(enumerator, &serial, &revocation, &r))
	{
		if (chunk_equals(subject_serial, serial))
		{
			*reason = r;
			*date = revocation;
			found = TRUE;
			break;
		}
	}
	enumerator->destroy(enumerator);
	return found;
}

/**
 * Add a base CRL candidate and update the verdict of its scope.
 */
static void add_base_crl(certificate_t *cand, array_t *scopes,
						 x509_t *subject, bool cache, identification_t *issuer,
						 array_t *dps)
{
	crl_scope_t *scope;
	time_t now, revocation;
	crl_reason_t reason;
	crl_t *crl = (crl_t*)cand;

	if (crl->is_delta_crl(crl, NULL))
	{
		cand->destroy(cand);
		return;
	}
	if (!crl_applies(crl, subject, issuer, dps))
	{
		DBG2(DBG_CFG, "  crl does not cover the certificate");
		cand->destroy(cand);
		return;
	}
	now = time(NULL);
	if (!crl_usable(cand, now))
	{
		cand->destroy(cand);
		return;
	}

	scope = get_crl_scope(scopes, crl);
	if (scope->base && !crl_is_newer(crl, (crl_t*)scope->base))
	{
		cand->destroy(cand);
		return;
	}

	if (find_revocation(crl, subject, &reason, &revocation))
	{
		scope->state.stale = !is_crl_valid(cand, now, cache);

		/* revocation is always valid even if stale */
		if (reason != CRL_REASON_CERTIFICATE_HOLD)
		{
			scope->state.valid = VALIDATION_REVOKED;
		}
		else
		{
			/* if the cert is on hold, a newer delta CRL may mark it as
			 * removed again or a full CRL might not list it at all */
			scope->state.valid = VALIDATION_ON_HOLD;
		}
		DBG1(DBG_CFG, "certificate was revoked on %T, reason: %N",
			 &revocation, TRUE, crl_reason_names, reason);
		DESTROY_IF(scope->base);
		scope->base = cand;
		return;
	}

	/* a newer full CRL that no longer lists an on-hold certificate ends that
	 * status within this scope */
	scope->state.stale = !is_crl_valid(cand, now, cache);
	scope->state.valid = scope->state.stale ? VALIDATION_STALE
											: VALIDATION_GOOD;
	DESTROY_IF(scope->base);
	scope->base = cand;
}

/**
 * Get the better of two delta CRLs, and check for usable CRL info.
 */
static certificate_t *get_better_delta_crl(x509_t *subject, certificate_t *cand,
										   certificate_t *best,
										   crl_scope_t *scope,
										   validation_state_t *state,
										   chunk_t *incomplete_ref, bool cache)
{
	crl_t *delta = (crl_t*)cand, *base = (crl_t*)scope->base;
	chunk_t delta_serial, base_serial, ref_serial = chunk_empty;
	crl_reason_t reason;
	time_t now, revocation;
	bool found;

	/* following RFC 5280, section 5.2.4, delta CRL and base must encode
	 * crlNumber, they must be (a) issued by the same issuer and (b) have the
	 * same scope and (d) the base's serial must be smaller than the delta's
	 * serial.  condition (c) is handled below */
	delta_serial = delta->get_serial(delta);
	base_serial = base->get_serial(base);
	if (!delta_serial.len || !base_serial.len ||
		!delta->is_delta_crl(delta, &ref_serial) ||
		!check_crl_scope(delta, base) ||
		chunk_compare(base_serial, delta_serial) >= 0)
	{
		cand->destroy(cand);
		return best;
	}
	now = time(NULL);
	if (!crl_usable(cand, now))
	{
		cand->destroy(cand);
		return best;
	}
	if (best && !crl_is_newer(delta, (crl_t*)best))
	{
		cand->destroy(cand);
		return best;
	}

	found = find_revocation(delta, subject, &reason, &revocation);
	if (found && reason != CRL_REASON_REMOVE_FROM_CRL)
	{
		/* revocation is always valid even if stale */
		state->stale = !is_crl_valid(cand, now, cache);
		if (reason != CRL_REASON_CERTIFICATE_HOLD)
		{
			state->valid = VALIDATION_REVOKED;
		}
		else
		{
			/* if the cert is on hold, a newer delta CRL may mark it as
			 * removed again */
			state->valid = VALIDATION_ON_HOLD;
		}
		DBG1(DBG_CFG, "certificate was revoked on %T, reason: %N",
			 &revocation, TRUE, crl_reason_names, reason);
		DESTROY_IF(best);
		return cand;
	}

	/* to build a complete CRL, the RFC requires that (c) the base CRL's serial
	 * must not be smaller than the one referenced by the delta CRL (we might be
	 * missing revocations that are only in that base), so only consider
	 * revocation but nothing else and report back the referenced serial */
	if (chunk_compare(base_serial, ref_serial) < 0)
	{
		DBG2(DBG_CFG, "  delta CRL #%#B references newer base CRL #%#B than we "
			 "have (#%#B)", &delta_serial, &ref_serial, &base_serial);

		if (!incomplete_ref->len ||
			chunk_compare(ref_serial, *incomplete_ref) > 0)
		{
			chunk_free(incomplete_ref);
			*incomplete_ref = chunk_clone(ref_serial);
		}
		cand->destroy(cand);
		return best;
	}

	if (found && reason == CRL_REASON_REMOVE_FROM_CRL)
	{
		state->stale = !is_crl_valid(cand, now, cache);
		state->valid = state->stale ? VALIDATION_STALE : VALIDATION_GOOD;
		DBG1(DBG_CFG, "certificate was removed from CRL on %T",
			 &revocation, TRUE);
		DESTROY_IF(best);
		return cand;
	}

	/* a delta CRL that doesn't explicitly list the certificate does not change
	 * the base CRL's on-hold status */
	state->stale = !is_crl_valid(cand, now, cache);
	if (scope->state.valid == VALIDATION_ON_HOLD)
	{
		state->valid = VALIDATION_ON_HOLD;
	}
	else
	{
		state->valid = state->stale ? VALIDATION_STALE : VALIDATION_GOOD;
	}
	DESTROY_IF(best);
	return cand;
}

/**
 * Look for a delta CRL for a given scope's base CRL and update its verdict.
 */
static void check_delta_crl(private_revocation_validator_t *this,
							x509_t *subject, crl_scope_t *scope)
{
	validation_state_t state = init_state(VALIDATION_SKIPPED, FALSE);
	crl_t *base = (crl_t*)scope->base;
	certificate_t *best = NULL, *current;
	enumerator_t *enumerator;
	identification_t *issuer_id;
	x509_cdp_t *cdp;
	chunk_t chunk, incomplete_ref = chunk_empty;

	chunk = base->get_authKeyIdentifier(base);
	if (chunk.len)
	{
		issuer_id = identification_create_from_encoding(ID_KEY_ID, chunk);
	}
	else
	{
		issuer_id = scope->base->get_issuer(scope->base);
		issuer_id = issuer_id->clone(issuer_id);
	}

	/* lookup cached delta CRLs via the base CRL's issuer identity */
	enumerator = lib->credmgr->create_cert_enumerator(lib->credmgr,
									CERT_X509_CRL, KEY_ANY, issuer_id, FALSE);
	while (enumerator->enumerate(enumerator, &current))
	{
		current->get_ref(current);
		best = get_better_delta_crl(subject, current, best, scope, &state,
									&incomplete_ref, FALSE);
		if (best && state.valid == VALIDATION_REVOKED)
		{	/* revoked certificates can't get unrevoked */
			break;
		}
	}
	enumerator->destroy(enumerator);

	/* fetch from URIs found in Freshest CRL extension */
	enumerator = base->create_delta_crl_uri_enumerator(base);
	while (!is_state_final(&state) &&
		   enumerator->enumerate(enumerator, &cdp))
	{
		current = this->fetcher->fetch_crl(this->fetcher, cdp->uri);
		if (current)
		{
			if (!current->has_issuer(current, issuer_id))
			{
				DBG1(DBG_CFG, "issuer of fetched delta CRL '%Y' does not match "
					 "base CRL's issuer '%Y'",
					 current->get_issuer(current),
					 scope->base->get_issuer(scope->base));
				current->destroy(current);
				continue;
			}
			best = get_better_delta_crl(subject, current, best, scope, &state,
										&incomplete_ref, TRUE);
			if (best == current && is_state_final(&state))
			{
				break;
			}
		}
	}
	enumerator->destroy(enumerator);
	issuer_id->destroy(issuer_id);

	if (best)
	{
		/* if the best usable delta CRL was issued after the base CRL referenced
		 * by a non-combinable delta, it should cover that base's state */
		if (incomplete_ref.len)
		{
			chunk_t serial = ((crl_t*)best)->get_serial((crl_t*)best);
			if (chunk_compare(serial, incomplete_ref) >= 0)
			{
				chunk_free(&incomplete_ref);
			}
		}
		best->destroy(best);
		scope->state = state;
	}
	/* if we found a delta CRL that references a newer base and the best usable
	 * delta doesn't cover it, we might be missing revocation information,
	 * so downgrade the verdict */
	if (incomplete_ref.len && scope->state.valid == VALIDATION_GOOD)
	{
		scope->state.valid = VALIDATION_STALE;
		scope->state.stale = TRUE;
	}
	chunk_free(&incomplete_ref);
}

/**
 * Check if the issuer of the given CRL matches
 */
static bool check_issuer(certificate_t *crl, x509_t *issuer,
						 identification_t *cdp_issuer)
{
	certificate_t *cissuer = (certificate_t*)issuer;
	identification_t *id;
	chunk_t chunk;
	bool matches = FALSE;

	if (cdp_issuer)
	{
		return crl->has_issuer(crl, cdp_issuer);
	}
	/* check SKI/AKI first, but fall back to DN matching */
	chunk = issuer->get_subjectKeyIdentifier(issuer);
	if (chunk.len)
	{
		id = identification_create_from_encoding(ID_KEY_ID, chunk);
		matches = crl->has_issuer(crl, id);
		id->destroy(id);
	}
	return matches || crl->has_issuer(crl, cissuer->get_subject(cissuer));
}

/**
 * Validate a x509 certificate using CRLs.
 */
static cert_validation_t check_crl(private_revocation_validator_t *this,
								   x509_t *subject, x509_t *issuer,
								   auth_cfg_t *auth)
{
	array_t *issuers, *dps, *scopes;
	crl_scope_t *scope;
	cert_validation_t valid;
	certificate_t *cissuer = (certificate_t*)issuer, *current;
	identification_t *issuer_id, *crl_issuer, *cdp_issuer;
	crl_dp_t *dp;
	char *uri;
	bool uri_found = FALSE;
	enumerator_t *enumerator;
	chunk_t chunk;
	int i, j;

	issuers = array_create(0, 2);
	dps = array_create(0, 2);
	scopes = array_create(0, 2);

	chunk = issuer->get_subjectKeyIdentifier(issuer);
	if (chunk.len)
	{
		issuer_id = identification_create_from_encoding(ID_KEY_ID, chunk);
	}
	else
	{	/* only the case if SHA-1 failed to produce a fallback key ID */
		issuer_id = cissuer->get_subject(cissuer);
		issuer_id = issuer_id->clone(issuer_id);
	}

	collect_issuers_and_dps(issuer_id, subject, issuers, dps);

	/* find cached/configured CRLs for each potential issuer first */
	for (i = 0; i < array_count(issuers); i++)
	{
		array_get(issuers, i, &crl_issuer);
		enumerator = lib->credmgr->create_cert_enumerator(lib->credmgr,
								CERT_X509_CRL, KEY_ANY, crl_issuer, FALSE);
		while (!scopes_revoked(scopes) &&
			   enumerator->enumerate(enumerator, &current))
		{
			current->get_ref(current);
			add_base_crl(current, scopes, subject, FALSE, crl_issuer, dps);
		}
		enumerator->destroy(enumerator);
	}
	if (scopes_final(scopes))
	{
		DBG1(DBG_CFG, "  using cached crl");
	}

	/* fetch from configured CDPs for the subject certificate issuer (we only
	 * store them for CA certificates, so no need to do so for CRLIssuers) */
	enumerator = lib->credmgr->create_cdp_enumerator(lib->credmgr,
													 CERT_X509_CRL, issuer_id);
	while (!scopes_final(scopes) && enumerator->enumerate(enumerator, &uri))
	{
		uri_found = TRUE;
		current = this->fetcher->fetch_crl(this->fetcher, uri);
		if (current)
		{
			if (!check_issuer(current, issuer, NULL))
			{
				DBG1(DBG_CFG, "issuer of fetched CRL '%Y' does not match CRL "
					 "issuer '%Y'", current->get_issuer(current),
					 cissuer->get_subject(cissuer));
				current->destroy(current);
				continue;
			}
			add_base_crl(current, scopes, subject, TRUE, issuer_id, dps);
		}
	}
	enumerator->destroy(enumerator);

	/* fetch from subject CDPs after checking the caches and configured CDPs */
	for (i = 0; !scopes_final(scopes) && i < array_count(dps); i++)
	{
		array_get(dps, i, &dp);
		uri_found = TRUE;
		current = this->fetcher->fetch_crl(this->fetcher, dp->uri);
		if (current)
		{
			identification_t *found_issuer = NULL;

			for (j = 0; j < array_count(dp->issuers); j++)
			{
				array_get(dp->issuers, j, &crl_issuer);
				cdp_issuer = crl_issuer != issuer_id ? crl_issuer : NULL;
				if (check_issuer(current, issuer, cdp_issuer))
				{
					found_issuer = crl_issuer;
					break;
				}
			}
			if (!found_issuer)
			{
				DBG1(DBG_CFG, "issuer of fetched CRL '%Y' does not match "
					 "certificate's issuer '%Y'%s",
					 current->get_issuer(current),
					 cissuer->get_subject(cissuer),
					 array_count(dp->issuers) > 1 ? " or any CRL issuers" : "");
				current->destroy(current);
				continue;
			}
			add_base_crl(current, scopes, subject, TRUE, found_issuer, dps);
		}
	}

	/* look for delta CRLs for the base CRL of each scope */
	for (i = 0; !scopes_revoked(scopes) && i < array_count(scopes); i++)
	{
		array_get(scopes, i, &scope);
		if (scope->base)
		{
			check_delta_crl(this, subject, scope);
		}
	}

	valid = combine_scopes(scopes);

	array_destroy_function(scopes, crl_scope_destroy, NULL);
	array_destroy_function(dps, crl_dp_destroy, NULL);
	array_destroy(issuers);
	issuer_id->destroy(issuer_id);

	/* an uri was found, but no result. switch validation state to failed */
	if (valid == VALIDATION_SKIPPED && uri_found)
	{
		valid = VALIDATION_FAILED;
	}
	if (valid == VALIDATION_SKIPPED)
	{	/* if we skipped CRL validation, we use the result of OCSP for
		 * constraint checking */
		auth->add(auth, AUTH_RULE_CRL_VALIDATION,
				  auth->get(auth, AUTH_RULE_OCSP_VALIDATION));
	}
	else
	{
		auth->add(auth, AUTH_RULE_CRL_VALIDATION, valid);
	}
	return valid;
}

METHOD(cert_validator_t, validate_online, bool,
	private_revocation_validator_t *this, certificate_t *subject,
	certificate_t *issuer, u_int pathlen, bool anchor, auth_cfg_t *auth)
{
	bool enable_ocsp, enable_crl;

	this->lock->lock(this->lock);
	enable_ocsp = this->enable_ocsp;
	enable_crl = this->enable_crl;
	this->lock->unlock(this->lock);

	if ((enable_ocsp || enable_crl) &&
		subject->get_type(subject) == CERT_X509 &&
		issuer->get_type(issuer) == CERT_X509)
	{
		DBG1(DBG_CFG, "checking certificate status of \"%Y\"",
					   subject->get_subject(subject));

		if (enable_ocsp)
		{
			switch (check_ocsp(this, (x509_t*)subject, (x509_t*)issuer,
							   auth, NULL))
			{
				case VALIDATION_GOOD:
					DBG1(DBG_CFG, "certificate status is good");
					return TRUE;
				case VALIDATION_REVOKED:
				case VALIDATION_ON_HOLD:
					/* has already been logged */
					lib->credmgr->call_hook(lib->credmgr, CRED_HOOK_REVOKED,
											subject);
					return FALSE;
				case VALIDATION_SKIPPED:
					DBG2(DBG_CFG, "ocsp check skipped, no ocsp found");
					break;
				case VALIDATION_STALE:
					DBG1(DBG_CFG, "ocsp information stale, fallback to crl");
					break;
				case VALIDATION_FAILED:
					DBG1(DBG_CFG, "ocsp check failed, fallback to crl");
					break;
			}
		}
		else
		{
			auth->add(auth, AUTH_RULE_OCSP_VALIDATION, VALIDATION_SKIPPED);
		}

		if (enable_crl)
		{
			switch (check_crl(this, (x509_t*)subject, (x509_t*)issuer, auth))
			{
				case VALIDATION_GOOD:
					DBG1(DBG_CFG, "certificate status is good");
					return TRUE;
				case VALIDATION_REVOKED:
				case VALIDATION_ON_HOLD:
					/* has already been logged */
					lib->credmgr->call_hook(lib->credmgr, CRED_HOOK_REVOKED,
											subject);
					return FALSE;
				case VALIDATION_FAILED:
				case VALIDATION_SKIPPED:
					DBG1(DBG_CFG, "certificate status is not available");
					break;
				case VALIDATION_STALE:
					DBG1(DBG_CFG, "certificate status is unknown, crl is stale");
					break;
			}
		}
		else
		{
			auth->add(auth, AUTH_RULE_CRL_VALIDATION,
					  auth->get(auth, AUTH_RULE_OCSP_VALIDATION));
		}

		lib->credmgr->call_hook(lib->credmgr, CRED_HOOK_VALIDATION_FAILED,
								subject);
	}
	return TRUE;
}

METHOD (cert_validator_t, ocsp, certificate_t *,
	private_revocation_validator_t *this, certificate_t *subject,
	certificate_t *issuer)
{
	certificate_t *response = NULL;
	auth_cfg_t *auth;
	bool enable_ocsp;

	this->lock->lock(this->lock);
	enable_ocsp = this->enable_ocsp;
	this->lock->unlock(this->lock);

	if (enable_ocsp &&
		subject->get_type(subject) == CERT_X509 &&
		issuer->get_type(issuer) == CERT_X509)
	{
		DBG1(DBG_CFG, "checking OCSP status of \"%Y\"",
			 subject->get_subject(subject));

		auth = auth_cfg_create();
		switch (check_ocsp(this, (x509_t*)subject, (x509_t*)issuer,
						   auth, &response))
		{
			case VALIDATION_GOOD:
			case VALIDATION_ON_HOLD:
			case VALIDATION_REVOKED:
				break;
			case VALIDATION_STALE:
			case VALIDATION_SKIPPED:
			case VALIDATION_FAILED:
				DESTROY_IF(response);
				response = NULL;
				break;
		}
		auth->destroy(auth);
	}
	return response;
}

METHOD(revocation_validator_t, reload, void,
	private_revocation_validator_t *this)
{
	bool enable_ocsp, enable_crl;

	enable_ocsp = lib->settings->get_bool(lib->settings,
						"%s.plugins.revocation.enable_ocsp", TRUE, lib->ns);
	enable_crl = lib->settings->get_bool(lib->settings,
						"%s.plugins.revocation.enable_crl", TRUE, lib->ns);

	this->lock->lock(this->lock);
	this->enable_ocsp = enable_ocsp;
	this->enable_crl = enable_crl;
	this->lock->unlock(this->lock);

	this->fetcher->reload_limits(this->fetcher);

	if (!enable_ocsp)
	{
		DBG1(DBG_LIB, "all OCSP validation disabled");
	}
	if (!enable_crl)
	{
		DBG1(DBG_LIB, "all CRL validation disabled");
	}
}

METHOD(revocation_validator_t, destroy, void,
	private_revocation_validator_t *this)
{
	this->fetcher->destroy(this->fetcher);
	this->lock->destroy(this->lock);
	free(this);
}

/**
 * See header
 */
revocation_validator_t *revocation_validator_create()
{
	private_revocation_validator_t *this;

	INIT(this,
		.public = {
			.validator.validate_online = _validate_online,
			.validator.ocsp = _ocsp,
			.reload = _reload,
			.destroy = _destroy,
		},
		.fetcher = revocation_fetcher_create(),
		.lock = spinlock_create(),
	);

	reload(this);

	return &this->public;
}
