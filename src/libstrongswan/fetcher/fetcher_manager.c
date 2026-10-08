/*
 * Copyright (C) 2014-2026 Tobias Brunner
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

#include "fetcher_manager.h"

#include <utils/debug.h>
#include <threading/rwlock.h>
#include <threading/mutex.h>
#include <collections/linked_list.h>
#include <collections/hashtable.h>

typedef struct private_fetcher_manager_t private_fetcher_manager_t;

/**
 * private data of fetcher_manager
 */
struct private_fetcher_manager_t {

	/**
	 * public functions
	 */
	fetcher_manager_t public;

	/**
	 * list of registered fetchers, as entry_t
	 */
	linked_list_t *fetchers;

	/**
	 * read write lock to list
	 */
	rwlock_t *lock;

	/**
	 * Table of fetch policies, as policy_entry_t
	 */
	hashtable_t *policies;

	/**
	 * Mutex to protect table above
	 */
	mutex_t *mutex;
};

typedef struct {
	/** associated fetcher construction function */
	fetcher_constructor_t create;
	/** URL this fetcher support */
	char *url;
} entry_t;

/**
 * destroy an entry_t
 */
static void entry_destroy(entry_t *entry)
{
	free(entry->url);
	free(entry);
}

METHOD(fetcher_manager_t, fetch, status_t,
	private_fetcher_manager_t *this, char *url, void *userdata, ...)
{
	enumerator_t *enumerator;
	status_t status = NOT_SUPPORTED;
	entry_t *entry;
	bool capable = FALSE;

	this->lock->read_lock(this->lock);
	enumerator = this->fetchers->create_enumerator(this->fetchers);
	while (enumerator->enumerate(enumerator, &entry))
	{
		fetcher_option_t opt;
		fetcher_t *fetcher;
		bool good = TRUE;
		host_t *host;
		va_list args;

		/* check URL support of fetcher */
		if (strncasecmp(entry->url, url, strlen(entry->url)))
		{
			continue;
		}
		/* create fetcher instance and set options */
		fetcher = entry->create();
		if (!fetcher)
		{
			continue;
		}
		va_start(args, userdata);
		while (good)
		{
			opt = va_arg(args, int);
			switch (opt)
			{
				case FETCH_REQUEST_DATA:
					good = fetcher->set_option(fetcher, opt,
											va_arg(args, chunk_t));
					continue;
				case FETCH_REQUEST_TYPE:
				case FETCH_REQUEST_HEADER:
					good = fetcher->set_option(fetcher, opt,
											va_arg(args, char*));
					continue;
				case FETCH_TIMEOUT:
					good = fetcher->set_option(fetcher, opt,
											va_arg(args, u_int));
					continue;
				case FETCH_CALLBACK:
					good = fetcher->set_option(fetcher, opt,
											va_arg(args, fetcher_callback_t));
					continue;
				case FETCH_RESPONSE_CODE:
					good = fetcher->set_option(fetcher, opt,
											va_arg(args, u_int*));
					continue;
				case FETCH_SOURCEIP:
					host = va_arg(args, host_t*);
					if (host && !host->is_anyaddr(host))
					{
						good = fetcher->set_option(fetcher, opt, host);
					}
					continue;
				case FETCH_MAX_REDIRECTS:
					good = fetcher->set_option(fetcher, opt,
											   va_arg(args, u_int));
					continue;
				case FETCH_MAX_SIZE:
					good = fetcher->set_option(fetcher, opt,
											   va_arg(args, u_int));
					continue;
				case FETCH_END:
					break;
			}
			break;
		}
		va_end(args);
		if (!good)
		{	/* fetcher does not support supplied options, try another */
			fetcher->destroy(fetcher);
			continue;
		}

		status = fetcher->fetch(fetcher, url, userdata);
		fetcher->destroy(fetcher);
		/* try another fetcher only if this one does not support that URL */
		if (status == NOT_SUPPORTED)
		{
			continue;
		}
		capable = TRUE;
		break;
	}
	enumerator->destroy(enumerator);
	this->lock->unlock(this->lock);
	if (!capable)
	{
		DBG1(DBG_LIB, "unable to fetch from %s, no capable fetcher found", url);
	}
	return status;
}

METHOD(fetcher_manager_t, add_fetcher, void,
	private_fetcher_manager_t *this, fetcher_constructor_t create, char *url)
{
	entry_t *entry;

	INIT(entry,
		.url = strdup(url),
		.create = create,
	);
	this->lock->write_lock(this->lock);
	this->fetchers->insert_last(this->fetchers, entry);
	this->lock->unlock(this->lock);
}

METHOD(fetcher_manager_t, remove_fetcher, void,
	private_fetcher_manager_t *this, fetcher_constructor_t create)
{
	enumerator_t *enumerator;
	entry_t *entry;

	this->lock->write_lock(this->lock);
	enumerator = this->fetchers->create_enumerator(this->fetchers);
	while (enumerator->enumerate(enumerator, &entry))
	{
		if (entry->create == create)
		{
			this->fetchers->remove_at(this->fetchers, enumerator);
			entry_destroy(entry);
		}
	}
	enumerator->destroy(enumerator);
	this->lock->unlock(this->lock);
}

/**
 * Fetch policy entry
 */
typedef struct {
	/** Public interface */
	fetch_policy_t public;
	/** Setting/lookup key */
	char *key;
	/** Previous list of prefixes as read from the setting */
	char *prefixes;
	/** Valid prefixes to check URIs against (as policy_prefix_t) */
	array_t *policy;
	/** Whether an unconfigured policy denies all URIs */
	bool deny_if_empty;
	/** Reference counter */
	refcount_t ref;
} policy_entry_t;

/**
 * URI prefix of a fetch policy
 */
typedef struct {
	/** URI prefix */
	char *prefix;
	/** Length of case-insensitive scheme://authority part */
	size_t ci_len;
} policy_prefix_t;

/**
 * Hash a policy entry
 */
static u_int policy_hash(const void *key)
{
	const policy_entry_t *policy = key;
	return chunk_hash_inc(chunk_from_str(policy->key),
						  chunk_hash(chunk_from_thing(policy->deny_if_empty)));
}

/**
 * Compare a policy entry for equality
 */
static bool policy_equals(const void *key, const void *other_key)
{
	const policy_entry_t *pol_a = key, *pol_b = other_key;
	return pol_a->deny_if_empty == pol_b->deny_if_empty &&
		   streq(pol_a->key, pol_b->key);
}

CALLBACK(destroy_policy_prefix, void,
	policy_prefix_t *this, int idx, void *user)
{
	free(this->prefix);
	free(this);
}

CALLBACK(destroy_policy_entry, void,
	policy_entry_t *this, const void *key)
{
	if (ref_put(&this->ref))
	{
		array_destroy_function(this->policy, destroy_policy_prefix, NULL);
		free(this->prefixes);
		free(this->key);
		free(this);
	}
}

/**
 * Check if the URI starts with the given prefix, comparing only the initial
 * scheme://authority part case-insensitively.
 */
static bool policy_prefix_matches(const policy_prefix_t *this, const char *uri)
{
	size_t len = strlen(this->prefix);

	if (!strncaseeq(uri, this->prefix, this->ci_len))
	{
		return FALSE;
	}
	return len <= this->ci_len ||
		   strneq(uri + this->ci_len, this->prefix + this->ci_len,
				  len - this->ci_len);
}

METHOD(fetch_policy_t, allowed, bool,
	policy_entry_t *this, const char *uri)
{
	policy_prefix_t *prefix;
	int i;

	/* the deny policy is only relevant if unconfigured */
	if (!this->prefixes[0])
	{
		return !this->deny_if_empty;
	}

	for (i = 0; i < array_count(this->policy); i++)
	{
		array_get(this->policy, i, &prefix);
		if (policy_prefix_matches(prefix, uri))
		{
			return TRUE;
		}
	}
	return FALSE;
}

METHOD(fetch_policy_t, destroy_policy, void,
	policy_entry_t *this)
{
	destroy_policy_entry(this, NULL);
}

/**
 * Determine the length of the case-insensitive scheme://authority part of the
 * given URI/prefix according to RFC 3986.  Returns 0 if no scheme is found, so
 * everything is compared case-sensitive.
 */
static size_t determine_ci_len(const char *prefix)
{
	const char *authority, *end;

	authority = strstr(prefix, "://");
	if (!authority)
	{
		return 0;
	}
	end = strpbrk(authority + 3, "/?#");
	if (!end)
	{
		return strlen(prefix);
	}
	if (*end == '/')
	{
		/* include the slash that starts the path, especially if this ends
		 * a host-restricted-only prefix */
		end++;
	}
	return end - prefix;
}

/**
 * Parse and validate the given comma-separated prefix list
 */
static array_t *parse_policy(const char *prefixes)
{
	enumerator_t *enumerator;
	policy_prefix_t *entry;
	array_t *array = NULL;
	char *prefix;
	int len;

	enumerator = enumerator_create_token(prefixes, ",", " ");
	while (enumerator->enumerate(enumerator, &prefix))
	{
		len = strlen(prefix);
		if (!len || prefix[len-1] != '/')
		{
			DBG1(DBG_CFG, "URL prefix '%s' does not end with '/', skipped",
				 prefix);
			continue;
		}
		INIT(entry,
			.prefix = strdup(prefix),
			.ci_len = determine_ci_len(prefix),
		);
		array_insert_create(&array, ARRAY_TAIL, entry);
	}
	enumerator->destroy(enumerator);
	return array;
}

/**
 * Create a policy entry from the given prefixes/flag and optional key.
 */
static policy_entry_t *create_policy_entry(const char *key,
										   const char *prefixes,
										   bool deny_if_empty)
{
	policy_entry_t *entry;

	INIT(entry,
		.public = {
			.allowed = _allowed,
			.destroy = _destroy_policy,
		},
		.key = strdupnull(key),
		.prefixes = strdup(prefixes),
		.policy = parse_policy(prefixes),
		.deny_if_empty = deny_if_empty,
		.ref = 1,
	);
	return entry;
}

METHOD(fetcher_manager_t, create_policy, fetch_policy_t*,
	private_fetcher_manager_t *this, const char *prefixes, bool deny_if_empty)
{
	return &create_policy_entry(NULL, prefixes ?: "", deny_if_empty)->public;
}

METHOD(fetcher_manager_t, get_policy, fetch_policy_t*,
	private_fetcher_manager_t *this, bool deny_if_empty, const char *key)
{
	policy_entry_t *entry, lookup = {
		.key = (char*)key,
		.deny_if_empty = deny_if_empty,
	};
	char *prefixes;

	prefixes = lib->settings->get_str(lib->settings, (char*)key, "", lib->ns);

	this->mutex->lock(this->mutex);
	entry = this->policies->get(this->policies, &lookup);
	if (entry && !streq(entry->prefixes, prefixes))
	{
		this->policies->remove(this->policies, entry);
		destroy_policy_entry(entry, NULL);
		entry = NULL;
	}
	if (!entry)
	{
		entry = create_policy_entry(key, prefixes, deny_if_empty);
		this->policies->put(this->policies, entry, entry);
	}
	ref_get(&entry->ref);
	this->mutex->unlock(this->mutex);
	return &entry->public;
}

METHOD(fetcher_manager_t, destroy, void,
	private_fetcher_manager_t *this)
{
	this->fetchers->destroy_function(this->fetchers, (void*)entry_destroy);
	this->policies->destroy_function(this->policies, destroy_policy_entry);
	this->mutex->destroy(this->mutex);
	this->lock->destroy(this->lock);
	free(this);
}

/*
 * see header file
 */
fetcher_manager_t *fetcher_manager_create()
{
	private_fetcher_manager_t *this;

	INIT(this,
		.public = {
			.fetch = _fetch,
			.add_fetcher = _add_fetcher,
			.remove_fetcher = _remove_fetcher,
			.create_policy = _create_policy,
			.get_policy = _get_policy,
			.destroy = _destroy,
		},
		.fetchers = linked_list_create(),
		.lock = rwlock_create(RWLOCK_TYPE_DEFAULT),
		.policies = hashtable_create(policy_hash, policy_equals, 0),
		.mutex = mutex_create(MUTEX_TYPE_DEFAULT),
	);

	return &this->public;
}
