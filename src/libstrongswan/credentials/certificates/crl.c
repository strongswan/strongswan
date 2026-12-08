/*
 * Copyright (C) 2026 Tobias Brunner
 * Copyright (C) 2008 Martin Willi
 * Copyright (C) 2006 Andreas Steffen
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

#include "crl.h"

#include <utils/debug.h>

ENUM(crl_reason_names, CRL_REASON_UNSPECIFIED, CRL_REASON_AA_COMPROMISE,
	"unspecified",
	"key compromise",
	"ca compromise",
	"affiliation changed",
	"superseded",
	"cessation of operation",
	"certificate hold",
	"reason #7",
	"remove from crl",
	"privilege withdrawn",
	"aa compromise",
);

ENUM(crl_reason_flag_names, CRL_REASON_FLAG_UNUSED, CRL_REASON_FLAG_AA_COMPROMISE,
	"unused",
	"key compromise",
	"ca compromise",
	"affiliation changed",
	"superseded",
	"cessation of operation",
	"certificate hold",
	"privilege withdrawn",
	"aa compromise",
);

/**
 * Check if this CRL is newer
 */
bool crl_is_newer(crl_t *this, crl_t *other)
{
	chunk_t this_num, other_num;
	bool newer;

	this_num = this->get_serial(this);
	other_num = other->get_serial(other);

	/* compare crlNumbers if available - otherwise use generic cert compare */
	if (this_num.ptr != NULL && other_num.ptr != NULL)
	{
		newer = chunk_compare(this_num, other_num) > 0;
		DBG1(DBG_LIB, "  crl #%#B is %s - existing crl #%#B %s",
			 &this_num, newer ? "newer" : "not newer",
			 &other_num, newer ? "replaced" : "retained");
	}
	else
	{
		newer = certificate_is_newer(&this->certificate, &other->certificate);
	}
	return newer;
}

/*
 * Described in header
 */
bool crl_same_scope(crl_t *a, crl_t *b)
{
	const crl_idp_t *idpa, *idpb;

	idpa = a->get_issuingDistributionPoint(a);
	idpb = b->get_issuingDistributionPoint(b);

	if (!idpa || !idpb)
	{
		return idpa == idpb;
	}
	/* RFC 5280 requires that the identical encoding is used in the
	 * issuingDistributionPoint extensions of base and delta CRLs */
	return chunk_equals(idpa->encoding, idpb->encoding);
}

/*
 * Described in header
 */
bool crl_idp_is_empty(const crl_idp_t *idp)
{
	return idp && !idp->only_certs && !idp->only_reasons && !idp->indirect &&
		   !array_count(idp->uris);
}

/*
 * Described in header
 */
void crl_idp_destroy(crl_idp_t *this)
{
	if (this)
	{
		array_destroy_function(this->uris, (void*)free, NULL);
		chunk_free(&this->encoding);
		free(this);
	}
}

/*
 * Described in header
 */
crl_idp_t *crl_idp_clone(const crl_idp_t *idp)
{
	crl_idp_t *clone;
	char *uri;
	int i;

	if (!idp)
	{
		return NULL;
	}

	INIT(clone,
		.only_certs = idp->only_certs,
		.only_reasons = idp->only_reasons,
		.indirect = idp->indirect,
		.encoding = chunk_clone(idp->encoding),
	);

	for (i = 0; i < array_count(idp->uris); i++)
	{
		array_get(idp->uris, i, &uri);
		array_insert_create(&clone->uris, ARRAY_TAIL, strdup(uri));
	}
	return clone;
}
