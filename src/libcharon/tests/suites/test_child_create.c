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
 * cover the given packet.  None of them may use the reqid of the trap policy,
 * otherwise, the kernel would use that SA for packets to the other subnets.
 */
static int count_covering_sas(ike_sa_t *ike_sa, child_init_args_t *args)
{
	enumerator_t *enumerator, *policies;
	traffic_selector_t *local, *remote;
	child_sa_t *child_sa;
	int count = 0;

	enumerator = ike_sa->create_child_sa_enumerator(ike_sa);
	while (enumerator->enumerate(enumerator, &child_sa))
	{
		if (!streq(child_sa->get_name(child_sa), "all"))
		{
			continue;
		}
		ck_assert(child_sa->get_reqid(child_sa) != args->reqid);
		policies = child_sa->create_policy_enumerator(child_sa);
		while (policies->enumerate(policies, &local, &remote))
		{
			if (args->src->is_contained_in(args->src, local) &&
				args->dst->is_contained_in(args->dst, remote))
			{
				count++;
			}
		}
		policies->destroy(policies);
	}
	enumerator->destroy(enumerator);
	return count;
}

/**
 * Packets to different subnets match the same trap policy on the initiator, but
 * the responder has a separate config for each subnet.  So each of them has to
 * result in a separate CHILD_SA on the same IKE_SA, no matter which subnet is
 * accessed first.  If a CHILD_SA already covers a packet, no other is created.
 */
START_TEST(test_packet_ts_multiple)
{
	child_init_args_t args = {};
	linked_list_t *local, *remote, *hosts;
	child_cfg_t *all;
	ike_sa_t *a, *b;
	message_t *msg;
	mark_t mark = {};
	uint32_t reqid = 0;
	int i, idx, count = countof(packet_ts_data);

	exchange_test_helper->establish_sa(exchange_test_helper,
									   &a, &b, NULL);

	all = create_packet_ts_cfgs(b);

	/* allocate a reqid for the TS of the trap policy */
	args.src = traffic_selector_create_from_cidr("127.0.0.1/32", IPPROTO_ICMP,
												 0, 65535);
	hosts = linked_list_create_with_items(a->get_my_host(a), NULL);
	local = all->get_traffic_selectors(all, TRUE, hosts);
	remote = all->get_traffic_selectors(all, FALSE, NULL);
	ck_assert_int_eq(SUCCESS,
			charon->kernel->alloc_reqid(charon->kernel, local, remote, mark,
										mark, 0, 0, NULL, &reqid));

	/* the packet in the last iteration is for the first subnet again */
	for (i = 0; i <= count; i++)
	{
		idx = (_i + i) % count;
		args.reqid = reqid;
		args.seq = i + 1;
		args.dst = traffic_selector_create_from_cidr(packet_ts_data[idx].packet,
													 IPPROTO_ICMP, 0, 65535);
		call_ikesa(a, initiate, all->get_ref(all), &args);
		if (i < count)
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
		/* no message is sent if there is already a CHILD_SA for the packet */
		ck_assert(!exchange_test_helper->sender->dequeue(
												exchange_test_helper->sender));
		assert_child_sa_count(a, 1 + min(i + 1, count));
		assert_child_sa_count(b, 1 + min(i + 1, count));
		ck_assert_int_eq(1, count_covering_sas(a, &args));
		args.dst->destroy(args.dst);
	}
	assert_sa_idle(a);
	assert_sa_idle(b);

	charon->kernel->release_reqid(charon->kernel, reqid);
	local->destroy_offset(local, offsetof(traffic_selector_t, destroy));
	remote->destroy_offset(remote, offsetof(traffic_selector_t, destroy));
	hosts->destroy(hosts);
	args.src->destroy(args.src);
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
	suite_add_tcase(s, tc);

	tc = tcase_create("collisions ike rekey");
	tcase_add_test(tc, test_collision_ike_rekey);
	suite_add_tcase(s, tc);

	tc = tcase_create("multiple key exchanges");
	tcase_add_test(tc, test_multi_ke);
	suite_add_tcase(s, tc);

	return s;
}
