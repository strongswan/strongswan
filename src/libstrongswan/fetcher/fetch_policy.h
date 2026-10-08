/*
 * Copyright (C) 2026 Tobias Brunner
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
 * @defgroup fetch_policy fetch_policy
 * @{ @ingroup fetcher
 */

#ifndef FETCH_POLICY_H_
#define FETCH_POLICY_H_

typedef struct fetch_policy_t fetch_policy_t;

/**
 * Check URIs against a configured policy. Can be created via
 * fetcher_manager_t::create_policy() or fetcher_manager_t::get_policy().
 *
 * As fetchers follow HTTP redirects transparently without rechecking the target
 * URIs, this should be combined with FETCH_MAX_REDIRECTS set to 0.
 */
struct fetch_policy_t {

	/**
	 * Check if the given URI is allowed by the current policy.
	 *
	 * Whether this fails if no policy is configured can be configured when
	 * creating the instance.
	 *
	 * @param uri		URI to check
	 * @return			TRUE if URI is allowed, FALSE otherwise
	 */
	bool (*allowed)(fetch_policy_t *this, const char *uri);

	/**
	 * Destroy this instance.
	 */
	void (*destroy)(fetch_policy_t *this);
};

#endif /** FETCH_POLICY_H_ @}*/
