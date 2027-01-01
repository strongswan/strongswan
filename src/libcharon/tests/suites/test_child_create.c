/*
 * Copyright (C) 2016-2026 Tobias Brunner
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

#include <daemon.h>
#include <tests/utils/exchange_test_helper.h>
#include <tests/utils/exchange_test_asserts.h>
#include <tests/utils/job_asserts.h>
#include <tests/utils/sa_asserts.h>

#include <encoding/payloads/nonce_payload.h>
#include <encoding/payloads/sa_payload.h>

/**
 * Convert the IKE_AUTH request to a minimal CREATE_CHILD_SA request
 */
static bool fake_create_child_sa(listener_t *listener, ike_sa_t *ike_sa,
								 message_t *message, bool incoming, bool plain)
{
	if (plain && !incoming &&
		message->get_exchange_type(message) == IKE_AUTH &&
		message->get_request(message))
	{
		enumerator_t *enumerator = message->create_payload_enumerator(message);
		nonce_payload_t *nonce;
		sa_payload_t *sa;
		payload_t *pld;

		while (enumerator->enumerate(enumerator, &pld))
		{
			message->remove_payload_at(message, enumerator);
			pld->destroy(pld);
		}
		enumerator->destroy(enumerator);

		/* an SA and a nonce payload are necessary to pass exchange rules */
		message->set_exchange_type(message, CREATE_CHILD_SA);
		sa = sa_payload_create(PLV2_SECURITY_ASSOCIATION);
		message->add_payload(message, (payload_t*)sa);
		nonce = nonce_payload_create(PLV2_NONCE);
		nonce->set_nonce(nonce, chunk_from_chars(0x00,0x00,0x00,0x00,0x00,0x00,
												 0x00,0x00,0x00,0x00,0x00,0x00,
												 0x00,0x00,0x00,0x00));
		message->add_payload(message, (payload_t*)nonce);
		free(listener);
		return FALSE;
	}
	return TRUE;
}

#define send_fake_create_child_sa() ({ \
	listener_t *_msg_listener; \
	INIT(_msg_listener, \
		.message = fake_create_child_sa, \
	); \
	exchange_test_helper->add_listener(exchange_test_helper, _msg_listener); \
})

/**
 * This ensures we don't accept a CREATE_CHILD_SA request before the IKE SA is
 * established.
 */
START_TEST(test_pre_establish)
{
	exchange_test_sa_conf_t conf = {
		.initiator = {
			.eap = TRUE,
		},
	};
	ike_sa_t *a, *b;
	ike_sa_id_t *id_a, *id_b;
	child_cfg_t *child_cfg;
	message_t *msg;
	status_t s;

	child_cfg = exchange_test_helper->create_sa(exchange_test_helper, &a, &b,
												&conf);
	id_a = a->get_id(a);
	id_b = b->get_id(b);

	call_ikesa(a, initiate, child_cfg, NULL);

	/* IKE_SA_INIT --> */
	id_b->set_initiator_spi(id_b, id_a->get_initiator_spi(id_a));
	exchange_test_helper->process_message(exchange_test_helper, b, NULL);
	/* <-- IKE_SA_INIT */
	assert_notify(IN, CHILDLESS_IKEV2_SUPPORTED);
	id_a->set_responder_spi(id_a, id_b->get_responder_spi(id_b));
	exchange_test_helper->process_message(exchange_test_helper, a, NULL);

	/* IKE_AUTH --> */
	assert_payload(IN, PLV2_SECURITY_ASSOCIATION);
	assert_payload(IN, PLV2_TS_INITIATOR);
	assert_payload(IN, PLV2_TS_RESPONDER);
	assert_no_payload(IN, PLV2_AUTH);
	exchange_test_helper->process_message(exchange_test_helper, b, NULL);

	if (_i == 0)
	{	/* test the regular case with EAP authentication */
		/* <-- IKE_AUTH */
		assert_payload(IN, PLV2_EAP);
		assert_payload(IN, PLV2_AUTH);
		assert_no_payload(IN, PLV2_SECURITY_ASSOCIATION);
		assert_no_payload(IN, PLV2_TS_INITIATOR);
		assert_no_payload(IN, PLV2_TS_RESPONDER);
		exchange_test_helper->process_message(exchange_test_helper, a, NULL);

		/* IKE_AUTH --> */
		assert_single_payload(IN, PLV2_EAP);
		exchange_test_helper->process_message(exchange_test_helper, b, NULL);

		/* <-- IKE_AUTH */
		assert_single_payload(IN, PLV2_EAP);
		exchange_test_helper->process_message(exchange_test_helper, a, NULL);

		/* IKE_AUTH --> */
		assert_single_payload(IN, PLV2_AUTH);
		exchange_test_helper->process_message(exchange_test_helper, b, NULL);
		assert_child_sa_count(b, 1);
		assert_ipsec_sas_installed(b, 1, 2);

		/* <-- IKE_AUTH */
		assert_payload(IN, PLV2_SECURITY_ASSOCIATION);
		assert_payload(IN, PLV2_TS_INITIATOR);
		assert_payload(IN, PLV2_TS_RESPONDER);
		assert_payload(IN, PLV2_AUTH);
		exchange_test_helper->process_message(exchange_test_helper, a, NULL);
		assert_child_sa_count(a, 1);
		assert_ipsec_sas_installed(a, 1, 2);

		assert_sa_idle(a);
		assert_sa_idle(b);
	}
	else
	{	/* after processing the IKE_AUTH response, we modify the next request to
		 * simulate an attacker that sends a CREATE_CHILD_SA request for the
		 * incomplete IKE SA */
		send_fake_create_child_sa();
		/* <-- IKE_AUTH */
		assert_payload(IN, PLV2_EAP);
		assert_payload(IN, PLV2_AUTH);
		assert_no_payload(IN, PLV2_SECURITY_ASSOCIATION);
		assert_no_payload(IN, PLV2_TS_INITIATOR);
		assert_no_payload(IN, PLV2_TS_RESPONDER);
		exchange_test_helper->process_message(exchange_test_helper, a, NULL);

		/* CREATE_CHILD_SA --> must be rejected without a response */
		s = exchange_test_helper->process_message(exchange_test_helper, b, NULL);
		ck_assert_int_eq(FAILED, s);
		msg = exchange_test_helper->sender->dequeue(exchange_test_helper->sender);
		ck_assert(!msg);
	}

	call_ikesa(a, destroy);
	call_ikesa(b, destroy);
}
END_TEST

/**
 * The peers try to create a new CHILD_SA that looks exactly the same
 * as the existing one, so it won't get initiated.
 */
START_TEST(test_duplicate)
{
	child_cfg_t *child_cfg;
	child_cfg_create_t child = {
		.mode = MODE_TUNNEL,
	};
	ike_sa_t *a, *b;

	exchange_test_helper->establish_sa(exchange_test_helper,
									   &a, &b, NULL);

	assert_no_jobs_scheduled();
	assert_hook_not_called(child_updown);
	assert_hook_not_called(message);
	child_cfg = child_cfg_create("child", &child);
	child_cfg->add_proposal(child_cfg, proposal_create_default(PROTO_ESP));
	child_cfg->add_traffic_selector(child_cfg, TRUE,
								traffic_selector_create_dynamic(0, 0, 65535));
	child_cfg->add_traffic_selector(child_cfg, FALSE,
								traffic_selector_create_dynamic(0, 0, 65535));
	child_cfg->get_ref(child_cfg);
	call_ikesa(a, initiate, child_cfg, NULL);
	assert_child_sa_count(a, 1);
	assert_sa_idle(a);

	call_ikesa(b, initiate, child_cfg, NULL);
	assert_child_sa_count(b, 1);
	assert_sa_idle(b);
	assert_hook();
	assert_hook();
	assert_scheduler();

	call_ikesa(a, destroy);
	call_ikesa(b, destroy);
}
END_TEST

/**
 * Subnets and addresses of packets used to test config selection
 */
static struct {
	char *subnet;
	char *packet;
} packet_ts_data[] = {
	{ "10.1.0.0/24", "10.1.0.5/32" },
	{ "10.2.0.0/24", "10.2.0.5/32" },
	{ "10.3.0.0/24", "10.3.0.5/32" },
};

/**
 * Add a separate config for each of the subnets to the given responder and
 * return a config for the initiator that covers all of them.
 */
static child_cfg_t *create_packet_ts_cfgs(ike_sa_t *responder)
{
	child_cfg_create_t child = {
		.mode = MODE_TUNNEL,
	};
	child_cfg_t *all, *cfg;
	peer_cfg_t *peer_cfg;
	int i;

	all = child_cfg_create("all", &child);
	all->add_proposal(all, proposal_create_default(PROTO_ESP));
	all->add_traffic_selector(all, TRUE,
							  traffic_selector_create_dynamic(0, 0, 65535));
	peer_cfg = responder->get_peer_cfg(responder);
	for (i = 0; i < countof(packet_ts_data); i++)
	{
		all->add_traffic_selector(all, FALSE,
				traffic_selector_create_from_cidr(packet_ts_data[i].subnet,
												  0, 0, 65535));

		cfg = child_cfg_create(packet_ts_data[i].subnet, &child);
		cfg->add_proposal(cfg, proposal_create_default(PROTO_ESP));
		cfg->add_traffic_selector(cfg, TRUE,
				traffic_selector_create_from_cidr(packet_ts_data[i].subnet,
												  0, 0, 65535));
		cfg->add_traffic_selector(cfg, FALSE,
				traffic_selector_create_dynamic(0, 0, 65535));
		peer_cfg->add_child_cfg(peer_cfg, cfg);
	}
	return all;
}

/**
 * The responder has a separate config for each of the subnets the initiator
 * proposes.  The one that covers the packet that triggered the negotiation has
 * to be selected, so the packet matches the negotiated TS.
 *
 * In the second half of the iterations, the source address of the packet is
 * not acceptable for the responder (like the address of a peer that gets a
 * virtual IP assigned), the destination has to be covered anyway.
 */
START_TEST(test_packet_ts)
{
	child_init_args_t args = {};
	enumerator_t *enumerator;
	traffic_selector_t *local, *remote;
	child_cfg_t *all;
	child_sa_t *child_sa;
	ike_sa_t *a, *b;
	bool covered = FALSE, other_src = _i >= countof(packet_ts_data);
	int i;

	exchange_test_helper->establish_sa(exchange_test_helper,
									   &a, &b, NULL);

	all = create_packet_ts_cfgs(b);

	args.src = traffic_selector_create_from_cidr(
								other_src ? "10.9.0.1/32" : "127.0.0.1/32",
								IPPROTO_ICMP, 0, 65535);
	i = _i % countof(packet_ts_data);
	args.dst = traffic_selector_create_from_cidr(packet_ts_data[i].packet,
												 IPPROTO_ICMP, 0, 65535);
	call_ikesa(a, initiate, all, &args);

	/* CREATE_CHILD_SA { SA, Ni, TSi, TSr } --> */
	exchange_test_helper->process_message(exchange_test_helper, b, NULL);
	assert_child_sa_count(b, 2);
	/* <-- CREATE_CHILD_SA { SA, Nr, TSi, TSr } */
	exchange_test_helper->process_message(exchange_test_helper, a, NULL);
	assert_child_sa_count(a, 2);

	enumerator = a->create_child_sa_enumerator(a);
	while (enumerator->enumerate(enumerator, &child_sa))
	{
		if (streq(child_sa->get_name(child_sa), "all"))
		{
			break;
		}
	}
	enumerator->destroy(enumerator);
	ck_assert_str_eq("all", child_sa->get_name(child_sa));

	enumerator = child_sa->create_policy_enumerator(child_sa);
	while (enumerator->enumerate(enumerator, &local, &remote))
	{
		covered |= (other_src || args.src->is_contained_in(args.src, local)) &&
				   args.dst->is_contained_in(args.dst, remote);
	}
	enumerator->destroy(enumerator);
	ck_assert(covered);

	args.src->destroy(args.src);
	args.dst->destroy(args.dst);
	call_ikesa(a, destroy);
	call_ikesa(b, destroy);
}
END_TEST

/**
 * Count the CHILD_SAs created from the initiator's config whose negotiated TS
 * cover the given packet.  Each narrowed CHILD_SA must have its own reqid,
 * distinct from that of the trap policy and the other subnets.
 */
static int count_covering_sas(ike_sa_t *ike_sa, child_init_args_t *args)
{
	enumerator_t *enumerator, *policies;
	traffic_selector_t *local, *remote;
	child_sa_t *child_sa;
	uint32_t reqids[countof(packet_ts_data)], reqid;
	int i, num = 0, count = 0;

	enumerator = ike_sa->create_child_sa_enumerator(ike_sa);
	while (enumerator->enumerate(enumerator, &child_sa))
	{
		if (!streq(child_sa->get_name(child_sa), "all"))
		{
			continue;
		}
		reqid = child_sa->get_reqid(child_sa);
		ck_assert(reqid && reqid != args->reqid);
		ck_assert(num < countof(reqids));
		for (i = 0; i < num; i++)
		{
			ck_assert(reqids[i] != reqid);
		}
		reqids[num++] = reqid;

		policies = child_sa->create_policy_enumerator(child_sa);
		while (policies->enumerate(policies, &local, &remote))
		{
			if (args->src->is_contained_in(args->src, local) &&
				args->dst->is_contained_in(args->dst, remote))
			{
				count++;
				break;
			}
		}
		policies->destroy(policies);
	}
	enumerator->destroy(enumerator);
	return count;
}

/**
 * Simulate an acquire for a packet covered by the trap policy.
 */
static void acquire_packet_sa(ike_sa_t *a, ike_sa_t *b, child_cfg_t *all,
							  uint32_t reqid, uint32_t seq, int idx,
							  bool create)
{
	child_init_args_t args = {
		.reqid = reqid,
		.seq = seq,
	};
	message_t *msg;

	args.src = traffic_selector_create_from_cidr("127.0.0.1/32", IPPROTO_ICMP,
												 0, 65535);
	args.dst = traffic_selector_create_from_cidr(packet_ts_data[idx].packet,
												 IPPROTO_ICMP, 0, 65535);
	call_ikesa(a, initiate, all->get_ref(all), &args);
	if (create)
	{
		/* CREATE_CHILD_SA { SA, Ni, TSi, TSr } --> */
		msg = exchange_test_helper->sender->dequeue(
												exchange_test_helper->sender);
		ck_assert_msg(msg, "no CHILD_SA initiated for %s",
					  packet_ts_data[idx].packet);
		exchange_test_helper->process_message(exchange_test_helper, b, msg);
		/* <-- CREATE_CHILD_SA { SA, Nr, TSi, TSr } */
		exchange_test_helper->process_message(exchange_test_helper, a, NULL);
	}
	ck_assert(!exchange_test_helper->sender->dequeue(
												exchange_test_helper->sender));
	ck_assert_int_eq(1, count_covering_sas(a, &args));
	args.dst->destroy(args.dst);
	args.src->destroy(args.src);
}

/**
 * Establish one CHILD_SA per subnet and return the reqid of the trap policy.
 */
static uint32_t establish_packet_sas(ike_sa_t *a, ike_sa_t *b, child_cfg_t *all,
									 int first)
{
	linked_list_t *local, *remote, *hosts;
	mark_t mark = {};
	uint32_t reqid = 0;
	int i, count = countof(packet_ts_data);

	hosts = linked_list_create_with_items(a->get_my_host(a), NULL);
	local = all->get_traffic_selectors(all, TRUE, hosts);
	remote = all->get_traffic_selectors(all, FALSE, NULL);
	ck_assert_int_eq(SUCCESS,
			charon->kernel->alloc_reqid(charon->kernel, local, remote, mark,
										mark, 0, 0, NULL, &reqid));
	local->destroy_offset(local, offsetof(traffic_selector_t, destroy));
	remote->destroy_offset(remote, offsetof(traffic_selector_t, destroy));
	hosts->destroy(hosts);

	for (i = 0; i < count; i++)
	{
		acquire_packet_sa(a, b, all, reqid, i + 1, (first + i) % count, TRUE);
		assert_child_sa_count(a, i + 2);
		assert_child_sa_count(b, i + 2);
	}
	return reqid;
}

/**
 * Packets to different subnets match the same trap policy on the initiator, but
 * the responder has a separate config for each subnet.  So each of them has to
 * result in a separate CHILD_SA on the same IKE_SA, no matter which subnet is
 * accessed first.  If a CHILD_SA already covers a packet, no other is created.
 */
START_TEST(test_packet_ts_multiple)
{
	ike_sa_t *a, *b;
	child_cfg_t *all;
	uint32_t reqid;
	int count = countof(packet_ts_data);

	exchange_test_helper->establish_sa(exchange_test_helper, &a, &b, NULL);
	all = create_packet_ts_cfgs(b);
	reqid = establish_packet_sas(a, b, all, _i);

	/* another packet for the first subnet must not trigger a new exchange */
	acquire_packet_sa(a, b, all, reqid, count + 1, _i, FALSE);
	assert_child_sa_count(a, count + 1);
	assert_child_sa_count(b, count + 1);
	assert_sa_idle(a);
	assert_sa_idle(b);

	charon->kernel->release_reqid(charon->kernel, reqid);
	all->destroy(all);
	call_ikesa(a, destroy);
	call_ikesa(b, destroy);
}
END_TEST

/**
 * Check the exact policy installed for a subnet on either peer.
 */
static void assert_packet_policy(child_sa_t *child, traffic_selector_t *src,
								 traffic_selector_t *dst)
{
	traffic_selector_t *local, *remote;
	enumerator_t *policies;

	ck_assert_int_eq(CHILD_INSTALLED, child->get_state(child));
	ck_assert_int_eq(CHILD_OUTBOUND_INSTALLED,
					 child->get_outbound_state(child));
	policies = child->create_policy_enumerator(child);
	ck_assert(policies->enumerate(policies, &local, &remote));
	ck_assert(src->equals(src, local));
	ck_assert(dst->equals(dst, remote));
	ck_assert(!policies->enumerate(policies, &local, &remote));
	policies->destroy(policies);
}

/**
 * Find the pair by the responder's config name and return both inbound SPIs.
 */
static void get_packet_spis(ike_sa_t *a, ike_sa_t *b, int idx, uint32_t *spis)
{
	traffic_selector_t *src, *dst;
	enumerator_t *enumerator;
	child_sa_t *local, *remote;
	char *subnet = packet_ts_data[idx].subnet;
	bool found = FALSE;

	enumerator = b->create_child_sa_enumerator(b);
	while (enumerator->enumerate(enumerator, &remote))
	{
		if (!streq(remote->get_name(remote), subnet))
		{
			continue;
		}
		ck_assert(!found);
		found = TRUE;
		spis[0] = remote->get_spi(remote, FALSE);
		spis[1] = remote->get_spi(remote, TRUE);
		local = a->get_child_sa(a, PROTO_ESP, spis[0], TRUE);
		ck_assert(local);
		ck_assert_str_eq("all", local->get_name(local));
		ck_assert_int_eq(spis[1], local->get_spi(local, FALSE));

		src = traffic_selector_create_from_cidr("127.0.0.1/32", 0, 0, 65535);
		dst = traffic_selector_create_from_cidr(subnet, 0, 0, 65535);
		assert_packet_policy(local, src, dst);
		assert_packet_policy(remote, dst, src);
		src->destroy(src);
		dst->destroy(dst);
	}
	enumerator->destroy(enumerator);
	ck_assert_msg(found, "no CHILD_SA for %s", subnet);
}

/**
 * Process the INFORMATIONAL exchange that deletes the old CHILD_SA.
 */
static void process_packet_delete(ike_sa_t *sa_i, ike_sa_t *sa_r)
{
	assert_single_payload(IN, PLV2_DELETE);
	exchange_test_helper->process_message(exchange_test_helper, sa_r, NULL);
	assert_single_payload(IN, PLV2_DELETE);
	exchange_test_helper->process_message(exchange_test_helper, sa_i, NULL);
}

/**
 * The second CHILD_SA is either missing or replaced.  The other subnets
 * must retain both SPIs and their original policies.
 */
static void assert_packet_sas(ike_sa_t *a, ike_sa_t *b, uint32_t spis[][2],
							  bool missing)
{
	uint32_t current[2];
	int i, count = countof(packet_ts_data);

	assert_child_sa_not_exists(a, spis[1][0]);
	assert_child_sa_not_exists(b, spis[1][1]);
	/* include the initial CHILD_SA established during IKE_AUTH */
	assert_child_sa_count(a, count + 1 - missing);
	assert_child_sa_count(b, count + 1 - missing);
	for (i = 0; i < count; i++)
	{
		if (missing && i == 1)
		{
			continue;
		}
		get_packet_spis(a, b, i, current);
		ck_assert((spis[i][0] != current[0]) == (i == 1));
		ck_assert((spis[i][1] != current[1]) == (i == 1));
	}
}

/**
 * Rekey only the second narrowed CHILD_SA, initiated by either peer.
 */
START_TEST(test_packet_ts_multiple_rekey)
{
	ike_sa_t *a, *b, *sa_i, *sa_r;
	child_cfg_t *all;
	uint32_t reqid, spis[countof(packet_ts_data)][2];
	int i, count = countof(packet_ts_data);

	exchange_test_helper->establish_sa(exchange_test_helper, &a, &b, NULL);
	all = create_packet_ts_cfgs(b);
	reqid = establish_packet_sas(a, b, all, 0);
	for (i = 0; i < count; i++)
	{
		get_packet_spis(a, b, i, spis[i]);
	}

	sa_i = _i ? b : a;
	sa_r = _i ? a : b;
	call_ikesa(sa_i, rekey_child_sa, PROTO_ESP, spis[1][_i]);
	assert_notify(IN, REKEY_SA);
	exchange_test_helper->process_message(exchange_test_helper, sa_r, NULL);
	exchange_test_helper->process_message(exchange_test_helper, sa_i, NULL);

	process_packet_delete(sa_i, sa_r);

	/* simulate the scheduled removal of the old inbound SAs */
	assert_child_sa_state(a, spis[1][0], CHILD_DELETED, CHILD_OUTBOUND_NONE);
	assert_child_sa_state(b, spis[1][1], CHILD_DELETED, CHILD_OUTBOUND_NONE);
	call_ikesa(a, delete_child_sa, PROTO_ESP, spis[1][0], FALSE);
	call_ikesa(b, delete_child_sa, PROTO_ESP, spis[1][1], FALSE);
	assert_packet_sas(a, b, spis, FALSE);
	acquire_packet_sa(a, b, all, reqid, count + 1, 1, FALSE);
	assert_sa_idle(a);
	assert_sa_idle(b);

	charon->kernel->release_reqid(charon->kernel, reqid);
	all->destroy(all);
	call_ikesa(a, destroy);
	call_ikesa(b, destroy);
}
END_TEST

/**
 * Delete the second narrowed CHILD_SA from either end, then trigger a new
 * acquire for that subnet using the original trap policy's reqid.
 */
START_TEST(test_packet_ts_multiple_delete_recreate)
{
	ike_sa_t *a, *b, *sa_i, *sa_r;
	child_cfg_t *all;
	uint32_t reqid, spis[countof(packet_ts_data)][2];
	int i, count = countof(packet_ts_data);

	exchange_test_helper->establish_sa(exchange_test_helper, &a, &b, NULL);
	all = create_packet_ts_cfgs(b);
	reqid = establish_packet_sas(a, b, all, 0);
	for (i = 0; i < count; i++)
	{
		get_packet_spis(a, b, i, spis[i]);
	}

	sa_i = _i ? b : a;
	sa_r = _i ? a : b;
	call_ikesa(sa_i, delete_child_sa, PROTO_ESP, spis[1][_i], FALSE);
	process_packet_delete(sa_i, sa_r);
	assert_packet_sas(a, b, spis, TRUE);

	/* only the missing subnet requires a new exchange */
	acquire_packet_sa(a, b, all, reqid, count + 1, 0, FALSE);
	acquire_packet_sa(a, b, all, reqid, count + 2, 1, TRUE);
	acquire_packet_sa(a, b, all, reqid, count + 3, 1, FALSE);
	assert_packet_sas(a, b, spis, FALSE);
	assert_sa_idle(a);
	assert_sa_idle(b);

	charon->kernel->release_reqid(charon->kernel, reqid);
	all->destroy(all);
	call_ikesa(a, destroy);
	call_ikesa(b, destroy);
}
END_TEST

/**
 * One of the peers tries to create a new CHILD_SA while the other concurrently
 * started to rekey the IKE_SA. TEMPORARY_FAILURE should be returned on both
 * sides and the peers should prepare to retry.
 */
START_TEST(test_collision_ike_rekey)
{
	child_cfg_t *child_cfg;
	child_cfg_create_t child = {
		.mode = MODE_TUNNEL,
		/* make sure this is not a duplicate of the initial CHILD_SA */
		.mark_out = { .value = 42, .mask = 0xffffffff },
	};
	ike_sa_t *a, *b;

	exchange_test_helper->establish_sa(exchange_test_helper,
									   &a, &b, NULL);

	assert_hook_not_called(child_updown);
	child_cfg = child_cfg_create("child", &child);
	child_cfg->add_proposal(child_cfg, proposal_create_default(PROTO_ESP));
	child_cfg->add_traffic_selector(child_cfg, TRUE,
								traffic_selector_create_dynamic(0, 0, 65535));
	child_cfg->add_traffic_selector(child_cfg, FALSE,
								traffic_selector_create_dynamic(0, 0, 65535));
	call_ikesa(a, initiate, child_cfg, NULL);
	assert_child_sa_count(a, 1);
	assert_hook();

	call_ikesa(b, rekey);

	/* CREATE_CHILD_SA { SA, Ni, [KEi,] TSi, TSr } --> */
	assert_hook_not_called(child_updown);
	assert_single_notify(OUT, TEMPORARY_FAILURE);
	exchange_test_helper->process_message(exchange_test_helper, b, NULL);
	assert_child_sa_count(b, 1);
	assert_hook();

	/* <-- CREATE_CHILD_SA { SA, Ni, KEi } */
	assert_single_notify(OUT, TEMPORARY_FAILURE);
	exchange_test_helper->process_message(exchange_test_helper, a, NULL);

	/* <-- CREATE_CHILD_SA { N(TEMP_FAIL) } */
	assert_hook_not_called(child_updown);
	assert_jobs_scheduled(1);
	exchange_test_helper->process_message(exchange_test_helper, a, NULL);
	assert_child_sa_count(a, 1);
	assert_scheduler();
	assert_hook();

	/* CREATE_CHILD_SA { N(TEMP_FAIL) } --> */
	assert_jobs_scheduled(1);
	exchange_test_helper->process_message(exchange_test_helper, b, NULL);
	assert_ike_sa_state(b, IKE_ESTABLISHED);
	assert_scheduler();

	/* make sure no message was sent after handling the TEMPORARY_FAILURE and
	 * that the task to retry creating the CHILD_SA is queued and not active
	 * and it can't be initiated immediately */
	ck_assert(!exchange_test_helper->sender->dequeue(exchange_test_helper->sender));
	assert_num_tasks(a, 0, TASK_QUEUE_ACTIVE);
	assert_num_tasks(a, 1, TASK_QUEUE_QUEUED);
	call_ikesa(a, initiate, NULL, NULL);
	assert_num_tasks(a, 0, TASK_QUEUE_ACTIVE);

	assert_sa_idle(b);

	call_ikesa(a, destroy);
	call_ikesa(b, destroy);
}
END_TEST

/**
 * One of the peers creates a new CHILD_SA using multiple key exchanges.
 */
START_TEST(test_multi_ke)
{
	peer_cfg_t *peer_cfg;
	child_cfg_t *child_cfg;
	child_cfg_create_t child = {
		.mode = MODE_TUNNEL,
	};
	ike_sa_t *a, *b;

	exchange_test_helper->establish_sa(exchange_test_helper,
									   &a, &b, NULL);

	assert_hook_not_called(child_updown);
	child_cfg = child_cfg_create("child", &child);
	child_cfg->add_proposal(child_cfg,
			proposal_create_from_string(PROTO_ESP,
										"aes256-sha256-modp3072-ke1_ecp256"));
	/* as configs are selected based on TS only, use a different protocol */
	child_cfg->add_traffic_selector(child_cfg, TRUE,
						traffic_selector_create_dynamic(6, 0, 65535));
	child_cfg->add_traffic_selector(child_cfg, FALSE,
						traffic_selector_create_dynamic(6, 0, 65535));
	call_ikesa(a, initiate, child_cfg, NULL);
	assert_child_sa_count(a, 1);
	peer_cfg = b->get_peer_cfg(b);
	peer_cfg->add_child_cfg(peer_cfg, child_cfg->get_ref(child_cfg));
	assert_hook();

	/* CREATE_CHILD_SA { SA, Ni, KEi, TSi, TSr } --> */
	assert_hook_not_called(child_updown);
	exchange_test_helper->process_message(exchange_test_helper, b, NULL);
	assert_child_sa_count(b, 1);

	/* <-- CREATE_CHILD_SA { SA, Nr, KEr, TSi, TSr, N(ADD_KE) } */
	assert_notify(IN, ADDITIONAL_KEY_EXCHANGE);
	exchange_test_helper->process_message(exchange_test_helper, a, NULL);
	assert_child_sa_count(a, 1);
	assert_hook();

	/* IKE_FOLLOWUP_KE { KEi N(ADD_KE) } --> */
	assert_hook_updown(child_updown, TRUE);
	assert_notify(IN, ADDITIONAL_KEY_EXCHANGE);
	exchange_test_helper->process_message(exchange_test_helper, b, NULL);
	assert_child_sa_count(b, 2);
	assert_hook();

	/* <-- IKE_FOLLOWUP_KE { KEr } */
	assert_hook_updown(child_updown, TRUE);
	assert_no_notify(IN, ADDITIONAL_KEY_EXCHANGE);
	exchange_test_helper->process_message(exchange_test_helper, a, NULL);
	assert_child_sa_count(a, 2);
	assert_hook();

	/* make sure no message was sent after creating the CHILD_SA */
	ck_assert(!exchange_test_helper->sender->dequeue(exchange_test_helper->sender));

	assert_sa_idle(a);
	assert_sa_idle(b);

	call_ikesa(a, destroy);
	call_ikesa(b, destroy);
}
END_TEST

Suite *child_create_suite_create()
{
	Suite *s;
	TCase *tc;

	s = suite_create("child create");

	tc = tcase_create("pre-establish");
	tcase_add_loop_test(tc, test_pre_establish, 0, 2);
	suite_add_tcase(s, tc);

	tc = tcase_create("initiate duplicate");
	tcase_add_test(tc, test_duplicate);
	suite_add_tcase(s, tc);

	tc = tcase_create("packet selectors");
	tcase_add_loop_test(tc, test_packet_ts, 0, 2 * countof(packet_ts_data));
	tcase_add_loop_test(tc, test_packet_ts_multiple, 0,
						countof(packet_ts_data));
	tcase_add_loop_test(tc, test_packet_ts_multiple_rekey, 0, 2);
	tcase_add_loop_test(tc, test_packet_ts_multiple_delete_recreate, 0, 2);
	suite_add_tcase(s, tc);

	tc = tcase_create("collisions ike rekey");
	tcase_add_test(tc, test_collision_ike_rekey);
	suite_add_tcase(s, tc);

	tc = tcase_create("multiple key exchanges");
	tcase_add_test(tc, test_multi_ke);
	suite_add_tcase(s, tc);

	return s;
}
