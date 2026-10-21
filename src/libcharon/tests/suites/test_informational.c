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

#include <encoding/payloads/notify_payload.h>

/**
 * Baseline test for INFORMATIONAL exchanges via DPD.
 */
START_TEST(test_dpd)
{
	ike_sa_t *a, *b;

	if (_i)
	{	/* responder sends DPD first */
		exchange_test_helper->establish_sa(exchange_test_helper,
										   &b, &a, NULL);
	}
	else
	{	/* initiator sends DPD first */
		exchange_test_helper->establish_sa(exchange_test_helper,
										   &a, &b, NULL);
	}
	call_ikesa(a, send_dpd);

	/* INFORMATIONAL --> */
	assert_message_empty(IN);
	exchange_test_helper->process_message(exchange_test_helper, b, NULL);
	/* <-- INFORMATIONAL */
	assert_message_empty(IN);
	exchange_test_helper->process_message(exchange_test_helper, a, NULL);

	call_ikesa(b, send_dpd);

	/* INFORMATIONAL --> */
	assert_message_empty(IN);
	exchange_test_helper->process_message(exchange_test_helper, a, NULL);
	/* <-- INFORMATIONAL */
	assert_message_empty(IN);
	exchange_test_helper->process_message(exchange_test_helper, b, NULL);

	call_ikesa(a, destroy);
	call_ikesa(b, destroy);
}
END_TEST

/**
 * Optional notify to add to INFORMATIONAL request.
 */
typedef struct {
	listener_t public;
	notify_payload_t *notify;
} informational_listener_t;

/**
 * Convert the IKE_AUTH request to an INFORMATIONAL request, optionally with
 * a specific notify attached.
 */
METHOD(listener_t, fake_informational, bool,
	informational_listener_t *this, ike_sa_t *ike_sa, message_t *message,
	bool incoming, bool plain)
{
	if (plain && !incoming &&
		message->get_exchange_type(message) == IKE_AUTH &&
		message->get_request(message))
	{
		enumerator_t *enumerator = message->create_payload_enumerator(message);
		payload_t *pld;

		while (enumerator->enumerate(enumerator, &pld))
		{
			message->remove_payload_at(message, enumerator);
			pld->destroy(pld);
		}
		enumerator->destroy(enumerator);

		message->set_exchange_type(message, INFORMATIONAL);
		if (this->notify)
		{
			message->add_payload(message, (payload_t*)this->notify);
		}
		free(this);
		return FALSE;
	}
	return TRUE;
}

#define send_fake_informational() ({ \
	informational_listener_t *_msg_listener; \
	INIT(_msg_listener, \
		.public = { \
			.message = _fake_informational, \
		}, \
	); \
	exchange_test_helper->add_listener(exchange_test_helper, \
									   (listener_t*)_msg_listener); \
})

#define send_fake_informational_auth_lifetime() ({ \
	informational_listener_t *_msg_listener; \
	uint32_t _time = 0; \
	notify_payload_t *_notify = notify_payload_create(PLV2_NOTIFY); \
	_notify->set_notify_type(_notify, AUTH_LIFETIME); \
	_notify->set_notification_data(_notify, chunk_from_thing(_time)); \
	INIT(_msg_listener, \
		.public = { \
			.message = _fake_informational, \
		}, \
		.notify = _notify, \
	); \
	exchange_test_helper->add_listener(exchange_test_helper, \
									   (listener_t*)_msg_listener); \
})

/**
 * This ensures we don't accept an INFORMATIONAL request before the IKE SA is
 * established.
 */
START_TEST(test_pre_establish)
{
	exchange_test_sa_conf_t conf = {};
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

	/* modify the next request to simulate an attacker that sends an empty
	 * or non-empty INFORMATIONAL request for the incomplete IKE SA */
	if (!_i)
	{
		send_fake_informational();
	}
	else
	{
		send_fake_informational_auth_lifetime();
	}
	/* <-- IKE_SA_INIT */
	id_a->set_responder_spi(id_a, id_b->get_responder_spi(id_b));
	exchange_test_helper->process_message(exchange_test_helper, a, NULL);

	/* INFORMATIONAL -> must be rejected without a response */
	s = exchange_test_helper->process_message(exchange_test_helper, b,
											  NULL);
	ck_assert_int_eq(FAILED, s);
	msg = exchange_test_helper->sender->dequeue(exchange_test_helper->sender);
	ck_assert(!msg);

	call_ikesa(a, destroy);
	call_ikesa(b, destroy);
}
END_TEST

Suite *informational_suite_create()
{
	Suite *s;
	TCase *tc;

	s = suite_create("informational");

	tc = tcase_create("dpd");
	tcase_add_loop_test(tc, test_dpd, 0, 2);
	suite_add_tcase(s, tc);

	tc = tcase_create("pre-establish");
	tcase_add_loop_test(tc, test_pre_establish, 0, 2);
	suite_add_tcase(s, tc);

	return s;
}
