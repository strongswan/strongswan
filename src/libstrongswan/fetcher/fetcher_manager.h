/*
 * Copyright (C) 2026 Tobias Brunner
 * Copyright (C) 2008 Martin Willi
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
 * @defgroup fetcher_manager fetcher_manager
 * @{ @ingroup fetcher
 */

#ifndef FETCHER_MANAGER_H_
#define FETCHER_MANAGER_H_

typedef struct fetcher_manager_t fetcher_manager_t;

#include <fetcher/fetcher.h>
#include <fetcher/fetch_policy.h>

/**
 * Fetches from URIs using registered fetcher_t instances.
 */
struct fetcher_manager_t {

	/**
	 * Fetch data from URI.
	 *
	 * The variable argument list contains fetcher_option_t's, followed
	 * by a option specific data argument.
	 * If no FETCH_CALLBACK function is given as option, userdata must be
	 * a chunk_t*. This chunk gets allocated, accumulated data using the
	 * fetcher_default_callback() function.
	 *
	 * @param uri			URI to fetch from
	 * @param userdata		userdata to pass to callback function.
	 * @param options		FETCH_END terminated fetcher_option_t arguments
	 * @return				status indicating result of fetch
	 */
	status_t (*fetch)(fetcher_manager_t *this, char *url, void *userdata, ...);

	/**
	 * Register a fetcher implementation.
	 *
	 * @param constructor	fetcher constructor function
	 * @param url			URL type this fetcher fetches, e.g. "http://"
	 */
	void (*add_fetcher)(fetcher_manager_t *this,
						fetcher_constructor_t constructor, char *url);

	/**
	 * Unregister a previously registered fetcher implementation.
	 *
	 * @param constructor	fetcher constructor function to unregister
	 */
	void (*remove_fetcher)(fetcher_manager_t *this,
						   fetcher_constructor_t constructor);

	/**
	 * Create the fetch policy for a comma-separated list of URI prefixes.
	 *
	 * If \p deny_if_empty is TRUE and the list of prefixes is empty, all
	 * checked URIs are denied.  Any non-empty list is considered an intentional
	 * restriction even if invalid.
	 *
	 * Valid prefixes must end with a slash to prevent extension issues.
	 *
	 * @param prefixes		URI prefixes (comma-separated)
	 * @param deny_if_empty	TRUE to deny all URIs if no policy configured
	 * @return				policy object, has to be destroyed after use
	 */
	fetch_policy_t *(*create_policy)(fetcher_manager_t *this,
									 const char *prefixes, bool deny_if_empty);

	/**
	 * Create or get the fetch policy for a comma-separated list of URI
	 * prefixes read from the given setting key ("%s" is replaced with the
	 * library namespace).
	 *
	 * If \p deny_if_empty is TRUE and no prefixes are configured, all checked
	 * URIs are denied.  Any non-empty setting is considered an intentional
	 * restriction even if invalid.
	 *
	 * Valid prefixes must end with a slash to prevent extension issues.
	 *
	 * @param deny_if_empty	TRUE to deny all URIs if no policy configured
	 * @param key			setting key for URI prefixes (comma-separated)
	 * @return				policy object, has to be destroyed after use
	 */
	fetch_policy_t *(*get_policy)(fetcher_manager_t *this, bool deny_if_empty,
								  const char *key);

	/**
	 * Destroy a fetcher_manager instance.
	 */
	void (*destroy)(fetcher_manager_t *this);
};

/**
 * Create a fetcher_manager instance.
 */
fetcher_manager_t *fetcher_manager_create();

#endif /** FETCHER_MANAGER_H_ @}*/
