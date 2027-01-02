/*
 * Copyright (C) 2018 Tobias Brunner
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

#include "test_suite.h"

#include <config/peer_cfg.h>
#include <config/child_cfg.h>

/**
 * Create a simple IKE config
 */
static ike_cfg_t *create_ike_cfg()
{
	ike_cfg_create_t ike = {
		.version = IKEV2,
		.local = "127.0.0.1",
		.local_port = 500,
		.remote = "127.0.0.1",
		.remote_port = 500,
	};
	return ike_cfg_create(&ike);
}

/**
 * Create a simple peer config
 */
static peer_cfg_t *create_peer_cfg()
{
	peer_cfg_create_t peer = {};

	return peer_cfg_create("peer", create_ike_cfg(), &peer);
}

static peer_cfg_t *peer_a, *peer_b;

START_SETUP(setup_replace)
{
	peer_a = create_peer_cfg();
	peer_b = create_peer_cfg();
}
END_SETUP

START_TEARDOWN(teardown_replace)
{
	peer_a->destroy(peer_a);
	peer_b->destroy(peer_b);
}
END_TEARDOWN

/**
 * Check if the changes are correctly reported
 * All given objects are destroyed
 */
static void test_replace(enumerator_t *changes, linked_list_t *rem,
						 linked_list_t *add)
{
	child_cfg_t *child;
	bool added;

	while (changes->enumerate(changes, &child, &added))
	{
		if (added)
		{
			ck_assert_msg(add->remove(add, child, NULL) == 1, "child config "
						  "was unexpectedly added");
		}
		else
		{
			ck_assert_msg(rem->remove(rem, child, NULL) == 1, "child config "
						  "was unexpectedly removed");
		}
	}
	changes->destroy(changes);
	ck_assert_msg(!rem->get_count(rem), "expected child config was not removed");
	ck_assert_msg(!add->get_count(add), "expected child config was not added");
	rem->destroy(rem);
	add->destroy(add);
}

/**
 * Check if the given child configs are contained in the peer config
 * The list is destroyed
 */
static void test_child_cfgs(peer_cfg_t *peer, linked_list_t *children)
{
	enumerator_t *enumerator;
	child_cfg_t *child;

	enumerator = peer->create_child_cfg_enumerator(peer);
	while (enumerator->enumerate(enumerator, &child))
	{
		ck_assert_msg(children->remove(children, child, NULL) == 1, "child "
					  "config was unexpectedly contained in peer config");
	}
	enumerator->destroy(enumerator);
	ck_assert_msg(!children->get_count(children), "expected child config was "
				  "not contained in peer config");
	children->destroy(children);
}

START_TEST(replace_child_cfgs_empty)
{
	child_cfg_create_t cfg = {};
	child_cfg_t *child;

	child = child_cfg_create("c", &cfg);
	peer_b->add_child_cfg(peer_b, child->get_ref(child));

	test_replace(peer_a->replace_child_cfgs(peer_a, peer_b),
				 linked_list_create(),
				 linked_list_create_with_items(child, NULL));
	test_child_cfgs(peer_a,
					linked_list_create_with_items(child, NULL));

	child->destroy(child);
}
END_TEST

START_TEST(replace_child_cfgs_same)
{
	child_cfg_create_t cfg = {};
	child_cfg_t *child;

	child = child_cfg_create("c", &cfg);
	peer_a->add_child_cfg(peer_a, child->get_ref(child));
	peer_b->add_child_cfg(peer_b, child->get_ref(child));

	test_replace(peer_a->replace_child_cfgs(peer_a, peer_b),
				 linked_list_create(),
				 linked_list_create());
	test_child_cfgs(peer_a,
					linked_list_create_with_items(child, NULL));

	child->destroy(child);
}
END_TEST

START_TEST(replace_child_cfgs_same_replace)
{
	child_cfg_create_t cfg = {};
	child_cfg_t *c1, *c2;

	c1 = child_cfg_create("c1", &cfg);
	peer_a->add_child_cfg(peer_a, c1->get_ref(c1));
	c2 = child_cfg_create("c2", &cfg);
	peer_b->add_child_cfg(peer_b, c2->get_ref(c2));

	test_replace(peer_a->replace_child_cfgs(peer_a, peer_b),
				 linked_list_create(),
				 linked_list_create());
	test_child_cfgs(peer_a,
					linked_list_create_with_items(c2, NULL));

	c1->destroy(c1);
	c2->destroy(c2);
}
END_TEST

START_TEST(replace_child_cfgs_clear)
{
	child_cfg_create_t cfg = {};
	child_cfg_t *child;

	child = child_cfg_create("c", &cfg);
	peer_a->add_child_cfg(peer_a, child->get_ref(child));

	test_replace(peer_a->replace_child_cfgs(peer_a, peer_b),
				 linked_list_create_with_items(child, NULL),
				 linked_list_create());
	test_child_cfgs(peer_a,
					linked_list_create());

	child->destroy(child);
}
END_TEST

START_TEST(replace_child_cfgs_mixed)
{
	child_cfg_create_t cfg1 = {}, cfg2 = { .mode = MODE_TUNNEL, };
	child_cfg_create_t cfg3 = { .mode = MODE_TRANSPORT};
	child_cfg_t *c1, *c2, *c3, *c4;

	c1 = child_cfg_create("c1", &cfg1);
	peer_a->add_child_cfg(peer_a, c1->get_ref(c1));
	c2 = child_cfg_create("c2", &cfg2);
	peer_a->add_child_cfg(peer_a, c2->get_ref(c2));

	c3 = child_cfg_create("c3", &cfg3);
	peer_b->add_child_cfg(peer_b, c3->get_ref(c3));
	c4 = child_cfg_create("c4", &cfg2);
	peer_b->add_child_cfg(peer_b, c4->get_ref(c4));

	test_replace(peer_a->replace_child_cfgs(peer_a, peer_b),
				 linked_list_create_with_items(c1, NULL),
				 linked_list_create_with_items(c3, NULL));
	test_child_cfgs(peer_a,
					linked_list_create_with_items(c3, c4, NULL));

	c1->destroy(c1);
	c2->destroy(c2);
	c3->destroy(c3);
	c4->destroy(c4);
}
END_TEST

/**
 * Data for select_child_cfg() tests, TS are comma-separated and those prefixed
 * with "icmp:" or "tcp/<port>:" are restricted to that protocol and port
 */
static struct {
	/** configs, the expected result doesn't depend on their order... */
	struct {
		char *name;
		char *local;
		char *remote;
		char *label;
	} cfgs[4];
	/** proposed local and remote TS and label */
	char *local;
	char *remote;
	char *label;
	/** name of the expected config, NULL if none should get selected */
	char *expected;
	/** ...unless this is set */
	bool ordered;
} select_data[] = {
	/* packet matches the second/third config, others match later TS better */
	{ {{ "a", "10.1.0.0/24", "10.9.0.1/32" },
	   { "b", "10.2.0.0/24", "10.9.0.1/32" },
	   { "c", "10.3.0.0/24", "10.9.0.1/32" }},
	  "icmp:10.2.0.5/32, 10.1.0.0/24, 10.2.0.0/24, 10.3.0.0/24",
	  "icmp:10.9.0.1/32, 10.9.0.1/32", NULL, "b" },
	{ {{ "a", "10.1.0.0/24", "10.9.0.1/32" },
	   { "b", "10.2.0.0/24", "10.9.0.1/32" },
	   { "c", "10.3.0.0/24", "10.9.0.1/32" }},
	  "icmp:10.3.0.5/32, 10.1.0.0/24, 10.2.0.0/24, 10.3.0.0/24",
	  "icmp:10.9.0.1/32, 10.9.0.1/32", NULL, "c" },
	{ {{ "a", "fd00:1::/64", "fd00:9::1/128" },
	   { "b", "fd00:2::/64", "fd00:9::1/128" }},
	  "fd00:2::5/128, fd00:1::/64, fd00:2::/64",
	  "fd00:9::1/128, fd00:9::1/128", NULL, "b" },
	/* the configs may also only differ in regards to the protocol... */
	{ {{ "icmp", "icmp:10.1.0.0/24", "10.9.0.1/32" },
	   { "ssh", "tcp/22:10.1.0.0/24", "10.9.0.1/32" }},
	  "tcp/22:10.1.0.5/32, icmp:10.1.0.0/24, tcp/22:10.1.0.0/24",
	  "tcp/50000:10.9.0.1/32, 10.9.0.1/32", NULL, "ssh" },
	/* ...or the port */
	{ {{ "https", "tcp/443:10.1.0.0/24", "10.9.0.1/32" },
	   { "ssh", "tcp/22:10.1.0.0/24", "10.9.0.1/32" }},
	  "tcp/22:10.1.0.5/32, tcp/443:10.1.0.0/24, tcp/22:10.1.0.0/24",
	  "tcp/50000:10.9.0.1/32, 10.9.0.1/32", NULL, "ssh" },
	/* the packet may be covered by any TS of a config, not only the first */
	{ {{ "a", "10.1.0.0/24", "10.9.0.1/32" },
	   { "nets", "10.4.0.0/24, 10.3.0.0/24", "10.9.0.1/32" }},
	  "icmp:10.3.0.5/32, 10.1.0.0/24, 10.2.0.0/24, 10.3.0.0/24",
	  "icmp:10.9.0.1/32, 10.9.0.1/32", NULL, "nets" },
	/* without exact matches, the overlap with the packet's TS decides */
	{ {{ "a", "10.1.0.0/28", "10.9.0.0/16" },
	   { "b", "10.1.0.16/28", "10.9.0.0/16" }},
	  "icmp:10.1.0.20/32, 10.1.0.0/16", "icmp:10.9.0.1/32, 10.9.0.0/16", NULL,
	  "b" },
	/* only the config that matches the other TS worst covers the packet */
	{ {{ "a", "10.1.0.0/24", "10.9.0.1/32" },
	   { "wide", "10.0.0.0/8", "10.9.0.1/32" }},
	  "icmp:10.2.0.5/32, 10.1.0.0/24, 10.2.0.0/24",
	  "icmp:10.9.0.1/32, 10.9.0.1/32", NULL, "wide" },
	/* if multiple configs cover it, the one that matches the other TS better */
	{ {{ "exact", "10.2.0.0/24", "10.9.0.1/32" },
	   { "wide", "10.0.0.0/8", "10.9.0.1/32" }},
	  "icmp:10.2.0.5/32, 10.1.0.0/24, 10.2.0.0/24",
	  "icmp:10.9.0.1/32, 10.9.0.1/32", NULL, "exact" },
	/* a config that covers both sides is preferred over one that covers one */
	{ {{ "local", "10.1.0.0/24, 10.2.0.0/24, 10.3.0.0/24, 10.4.0.0/24",
		 "10.9.0.2/32" },
	   { "both", "10.2.0.0/24", "10.9.0.1/32" }},
	  "icmp:10.2.0.5/32, 10.1.0.0/24, 10.2.0.0/24, 10.3.0.0/24, 10.4.0.0/24",
	  "icmp:10.9.0.1/32, 10.9.0.0/24", NULL, "both" },
	/* the first TS of one side might not be acceptable for any config, e.g. if
	 * it's the address of a peer that gets a virtual IP assigned */
	{ {{ "a", "10.1.0.0/24", "10.3.0.1/32" },
	   { "b", "10.2.0.0/24", "10.3.0.1/32" }},
	  "icmp:10.2.0.5/32, 10.1.0.0/24, 10.2.0.0/24",
	  "icmp:192.168.0.100/32, 0.0.0.0/0", NULL, "b" },
	/* even if a config for another subnet covers that address, covering the
	 * packet's destination takes precedence */
	{ {{ "src", "10.1.0.0/24", "192.168.0.0/16" },
	   { "dst", "10.2.0.0/24", "10.3.0.1/32" }},
	  "icmp:10.2.0.5/32, 10.1.0.0/24, 10.2.0.0/24",
	  "icmp:192.168.0.100/32, 0.0.0.0/0", NULL, "dst" },
	/* or only a single TS is proposed for it, which may just get narrowed */
	{ {{ "a", "10.1.0.0/24", "10.9.0.1/32" },
	   { "b", "10.2.0.0/24", "10.9.0.1/32" },
	   { "c", "10.3.0.0/24", "10.9.0.1/32" }},
	  "icmp:10.2.0.5/32, 10.1.0.0/24, 10.2.0.0/24, 10.3.0.0/24",
	  "10.9.0.0/24", NULL, "b" },
	/* two TS on one side are enough for the first to be from a packet */
	{ {{ "a", "10.1.0.0/24", "10.9.0.1/32" },
	   { "b", "10.2.0.0/24", "10.9.0.1/32" }},
	  "icmp:10.2.0.5/32, 10.1.0.0/24", "10.9.0.1/32", NULL, "b" },
	{ {{ "a", "10.9.0.1/32", "10.1.0.0/24" },
	   { "b", "10.9.0.1/32", "10.2.0.0/24" }},
	  "10.9.0.1/32", "icmp:10.2.0.5/32, 10.1.0.0/24", NULL, "b" },
	/* covering a single TS doesn't count if the other side isn't covered */
	{ {{ "a", "10.9.0.0/24", "10.1.0.0/24" },
	   { "b", "10.9.0.1/32", "10.2.0.0/24" }},
	  "10.9.0.0/24", "icmp:10.2.0.5/32, 10.1.0.0/24, 10.2.0.0/24", NULL,
	  "b" },
	{ {{ "a", "10.1.0.0/24", "10.9.0.0/24" },
	   { "b", "10.2.0.0/24", "10.9.0.1/32" }},
	  "icmp:10.2.0.5/32, 10.1.0.0/24, 10.2.0.0/24", "10.9.0.0/24", NULL,
	  "b" },
	/* the same if no config covers the first TS of the side with multiple TS */
	{ {{ "single", "10.1.0.0/24", "10.9.0.0/24" },
	   { "nets", "10.1.0.0/24, 10.2.0.0/24", "10.9.0.1/32" }},
	  "icmp:10.3.0.5/32, 10.1.0.0/24, 10.2.0.0/24", "10.9.0.0/24", NULL,
	  "nets" },
	/* but a config that also covers that single TS is still preferred */
	{ {{ "local", "10.1.0.0/24, 10.2.0.0/24", "10.9.0.1/32" },
	   { "both", "10.0.0.0/8", "10.9.0.0/24" }},
	  "icmp:10.2.0.5/32, 10.1.0.0/24, 10.2.0.0/24", "10.9.0.0/24", NULL,
	  "both" },
	/* if no config covers the first TS on any side, only the rating counts */
	{ {{ "nets", "10.1.0.0/24, 10.2.0.0/24", "10.9.0.1/32" },
	   { "other", "10.4.0.0/24", "10.9.0.1/32" }},
	  "icmp:10.3.0.5/32, 10.1.0.0/24, 10.2.0.0/24, 10.4.0.0/24",
	  "icmp:10.9.0.2/32, 10.9.0.0/24", NULL, "nets" },
	/* which is higher for matches of earlier TS */
	{ {{ "a", "10.1.0.0/24", "10.9.0.1/32" },
	   { "b", "10.2.0.0/24", "10.9.0.1/32" }},
	  "icmp:10.3.0.5/32, 10.1.0.0/24, 10.2.0.0/24", "10.9.0.1/32", NULL,
	  "a" },
	/* the first TS doesn't have to be from a packet, it can also be a range */
	{ {{ "nets", "10.1.1.0/24, 10.2.0.0/24", "10.9.0.1/32" },
	   { "wide", "10.1.0.0/16", "10.9.0.1/32" }},
	  "10.1.0.0/16, 10.2.0.0/24, 10.1.1.0/24", "10.9.0.1/32", NULL, "wide" },
	/* or just the first of several subnets, no matter how many others match */
	{ {{ "first", "10.1.0.0/24", "10.9.0.0/24" },
	   { "rest", "10.2.0.0/24, 10.3.0.0/24, 10.4.0.0/24", "10.9.0.0/24" }},
	  "10.1.0.0/24, 10.2.0.0/24, 10.3.0.0/24, 10.4.0.0/24", "10.9.0.0/24",
	  NULL, "first" },
	/* or everything, many partial matches don't outweigh that either */
	{ {{ "split", "10.1.0.0/24, 10.2.0.0/24, 10.3.0.0/24, 10.4.0.0/24, "
		 "10.5.0.0/24, 10.6.0.0/24", "10.9.0.1/32" },
	   { "full", "0.0.0.0/0", "10.9.0.1/32" }},
	  "0.0.0.0/0, ::/0", "0.0.0.0/0, ::/0", NULL, "full" },
	/* with one TS per side, the exact remote match still outweighs two
	 * overlaps, even if the second config covers both ranges in full */
	{ {{ "partial", "10.1.0.0/25", "10.2.0.0/24" },
	   { "full", "10.1.0.0/16", "10.2.0.0/16" }},
	  "10.1.0.0/24", "10.2.0.0/24", NULL, "partial" },
	/* with single TS, the first of two configs with the same rating is used */
	{ {{ "specific", "10.1.0.0/16", "10.9.0.1/32" },
	   { "any", "0.0.0.0/0", "0.0.0.0/0" }},
	  "0.0.0.0/0", "10.9.0.1/32", NULL, "specific", TRUE },
	/* configs without matching label are ignored even if they cover it */
	{ {{ "x-a", "10.1.0.0/24", "10.9.0.1/32", "x" },
	   { "x-b", "10.2.0.0/24", "10.9.0.1/32", "x" },
	   { "none-b", "10.2.0.0/24", "10.9.0.1/32" }},
	  "icmp:10.2.0.5/32, 10.1.0.0/24, 10.2.0.0/24",
	  "icmp:10.9.0.1/32, 10.9.0.1/32", "x", "x-b" },
	{ {{ "x-b", "10.2.0.0/24", "10.9.0.1/32", "x" },
	   { "y-a", "10.1.0.0/24", "10.9.0.1/32", "y" }},
	  "icmp:10.2.0.5/32, 10.1.0.0/24, 10.2.0.0/24",
	  "icmp:10.9.0.1/32, 10.9.0.1/32", "y", "y-a" },
	/* a matching label doesn't help if the TS on one side don't match at all */
	{ {{ "x-a", "10.1.0.0/24", "10.9.0.1/32", "x" },
	   { "x-b", "10.2.0.0/24", "10.8.0.1/32", "x" }},
	  "icmp:10.2.0.5/32, 10.1.0.0/24, 10.2.0.0/24", "10.9.0.1/32", "x", "x-a" },
	{ {{ "x-b", "10.2.0.0/24", "10.8.0.1/32", "x" }},
	  "10.2.0.0/24", "10.9.0.1/32", "x", NULL },
	{ {{ "x-b", "10.2.0.0/24", "10.9.0.1/32", "x" }},
	  "10.1.0.0/24", "10.9.0.1/32", "x", NULL },
	/* nor do matching TS if the label doesn't match */
	{ {{ "x-b", "10.2.0.0/24", "10.9.0.1/32", "x" }},
	  "10.2.0.0/24", "10.9.0.1/32", "y", NULL },
};

/**
 * Parse a comma-separated list of TS
 */
static linked_list_t *parse_ts(char *str)
{
	enumerator_t *enumerator;
	linked_list_t *list;
	uint16_t from_port, to_port;
	uint8_t protocol;
	char *ts;

	list = linked_list_create();
	enumerator = enumerator_create_token(str, ",", " ");
	while (enumerator->enumerate(enumerator, &ts))
	{
		protocol = 0;
		from_port = 0;
		to_port = 65535;
		if (strpfx(ts, "icmp:"))
		{
			protocol = IPPROTO_ICMP;
			ts += strlen("icmp:");
		}
		else if (strpfx(ts, "tcp/"))
		{
			protocol = IPPROTO_TCP;
			from_port = to_port = strtoul(ts + strlen("tcp/"), &ts, 10);
			ts++;
		}
		list->insert_last(list, traffic_selector_create_from_cidr(ts, protocol,
														from_port, to_port));
	}
	enumerator->destroy(enumerator);
	return list;
}

/**
 * Add the config with the given index to the peer config
 */
static void add_select_cfg(peer_cfg_t *peer_cfg, int test, int idx)
{
	child_cfg_create_t create = {
		.mode = MODE_TUNNEL,
		/* don't let the result depend on the SELinux policy of the system */
		.label_mode = SEC_LABEL_MODE_SIMPLE,
	};
	traffic_selector_t *ts;
	linked_list_t *list;
	child_cfg_t *cfg;
	bool local = TRUE;

	if (!select_data[test].cfgs[idx].name)
	{
		return;
	}
	if (select_data[test].cfgs[idx].label)
	{
		create.label = sec_label_from_string(select_data[test].cfgs[idx].label);
	}
	cfg = child_cfg_create(select_data[test].cfgs[idx].name, &create);
	DESTROY_IF(create.label);
	do
	{
		list = parse_ts(local ? select_data[test].cfgs[idx].local
							  : select_data[test].cfgs[idx].remote);
		while (list->remove_first(list, (void**)&ts) == SUCCESS)
		{
			cfg->add_traffic_selector(cfg, local, ts);
		}
		list->destroy(list);
		local = !local;
	}
	while (!local);
	peer_cfg->add_child_cfg(peer_cfg, cfg);
}

START_TEST(test_select_child_cfg)
{
	linked_list_t *local, *remote, *hosts, *labels;
	peer_cfg_t *peer_cfg;
	child_cfg_t *cfg;
	int i, reverse, count = countof(select_data[_i].cfgs);

	local = parse_ts(select_data[_i].local);
	remote = parse_ts(select_data[_i].remote);
	hosts = linked_list_create();
	labels = linked_list_create();
	if (select_data[_i].label)
	{
		labels->insert_last(labels,
							sec_label_from_string(select_data[_i].label));
	}

	for (reverse = 0; reverse < (select_data[_i].ordered ? 1 : 2); reverse++)
	{
		peer_cfg = create_peer_cfg();
		for (i = 0; i < count; i++)
		{
			add_select_cfg(peer_cfg, _i, reverse ? count - 1 - i : i);
		}
		cfg = peer_cfg->select_child_cfg(peer_cfg, local, remote, hosts, hosts,
										 labels, labels);
		if (select_data[_i].expected)
		{
			ck_assert(cfg);
			ck_assert_str_eq(select_data[_i].expected, cfg->get_name(cfg));
			cfg->destroy(cfg);
		}
		else
		{
			ck_assert(!cfg);
		}
		peer_cfg->destroy(peer_cfg);
	}

	local->destroy_offset(local, offsetof(traffic_selector_t, destroy));
	remote->destroy_offset(remote, offsetof(traffic_selector_t, destroy));
	labels->destroy_offset(labels, offsetof(sec_label_t, destroy));
	hosts->destroy(hosts);
}
END_TEST

Suite *peer_cfg_suite_create()
{
	Suite *s;
	TCase *tc;

	s = suite_create("peer_cfg");

	tc = tcase_create("replace_child_cfgs");
	tcase_add_checked_fixture(tc, setup_replace, teardown_replace);
	tcase_add_test(tc, replace_child_cfgs_empty);
	tcase_add_test(tc, replace_child_cfgs_same);
	tcase_add_test(tc, replace_child_cfgs_same_replace);
	tcase_add_test(tc, replace_child_cfgs_clear);
	tcase_add_test(tc, replace_child_cfgs_mixed);
	suite_add_tcase(s, tc);

	tc = tcase_create("select_child_cfg");
	tcase_add_loop_test(tc, test_select_child_cfg, 0, countof(select_data));
	suite_add_tcase(s, tc);

	return s;
}
