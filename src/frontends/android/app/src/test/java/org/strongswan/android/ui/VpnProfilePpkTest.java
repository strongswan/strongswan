/*
 * Copyright (C) 2026 strongSwan contributors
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

package org.strongswan.android.ui;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.json.JSONObject;
import org.junit.Test;
import org.strongswan.android.data.VpnProfile;
import org.strongswan.android.ui.VpnProfileImportActivity.ParsedVpnProfile;

import java.util.Collections;
import java.util.Map;

public class VpnProfilePpkTest
{
	/* The Android framework classes are stubs on the local JVM. */
	private JSONObject object(Map<String, Object> fields)
	{
		JSONObject obj = mock(JSONObject.class);
		when(obj.keys()).thenAnswer(invocation -> fields.keySet().iterator());
		when(obj.length()).thenReturn(fields.size());
		fields.forEach((key, value) -> {
			when(obj.has(key)).thenReturn(true);
			when(obj.opt(key)).thenReturn(value);
			if (value instanceof JSONObject)
			{
				when(obj.optJSONObject(key)).thenReturn((JSONObject)value);
			}
		});
		return obj;
	}

	private JSONObject profile(Map<String, Object> ppk)
	{
		return object(Map.of("ppk", object(ppk)));
	}

	private void assertRejected(ParsedVpnProfile parsed,
								Map<String, Object> ppk)
	{
		assertThat(parsed.parsePpk(profile(ppk))).isFalse();
	}

	@Test
	public void testLegacyProfile()
	{
		ParsedVpnProfile parsed = new ParsedVpnProfile();
		assertThat(parsed.parsePpk(object(Map.of("name", "test")))).isTrue();
		assertThat(parsed.getPpkId()).isNull();
		assertThat(parsed.isPpkRequired()).isFalse();
		assertThat(parsed.getFlags()).isZero();
	}

	@Test
	public void testRequiredByDefault()
	{
		ParsedVpnProfile parsed = new ParsedVpnProfile();
		assertThat(parsed.parsePpk(profile(Map.of("id", "key 01")))).isTrue();
		assertThat(parsed.getPpkId()).isEqualTo("key 01");
		assertThat(parsed.isPpkRequired()).isTrue();
		assertThat(parsed.clone().isPpkRequired()).isTrue();
	}

	@Test
	public void testExplicitPolicy()
	{
		for (boolean required : new boolean[]{true, false})
		{
			ParsedVpnProfile parsed = new ParsedVpnProfile();
			parsed.setFlags(VpnProfile.FLAGS_STRICT_REVOCATION);
			JSONObject input = profile(Map.of("id", "test",
											  "required", required));
			assertThat(parsed.parsePpk(input)).isTrue();
			assertThat(parsed.isPpkRequired()).isEqualTo(required);
			int strict = parsed.getFlags() & VpnProfile.FLAGS_STRICT_REVOCATION;
			assertThat(strict).isNotZero();
		}
	}

	@Test
	public void testInvalidMetadata()
	{
		ParsedVpnProfile parsed = new ParsedVpnProfile();
		assertThat(parsed.parsePpk(object(Map.of("ppk", "inline")))).isFalse();
		assertRejected(parsed, Map.of());
		assertRejected(parsed, Map.of("required", true));
		assertRejected(parsed, Map.of("id", 42));
		assertRejected(parsed, Map.of("id", "key", "required", "false"));
		assertRejected(parsed, Map.of("id", "key", "required", 0));
		assertRejected(parsed, Collections.singletonMap("id", null));
		assertThat(parsed.getPpkId()).isNull();
	}

	@Test
	public void testStorageChoiceIsLocal()
	{
		ParsedVpnProfile parsed = new ParsedVpnProfile();
		assertRejected(parsed, Map.of("id", "test", "remember", true));
		assertRejected(parsed, Map.of("id", "test", "remember", false));
	}

	@Test
	public void testRejectEmbeddedKeys()
	{
		ParsedVpnProfile parsed = new ParsedVpnProfile();
		String[] fields = {
			"key", "secret", "hex", "base64", "value", "unknown"
		};
		for (String field : fields)
		{
			assertRejected(parsed, Map.of("id", "test", field, "inline"));
		}
		JSONObject secret = object(Map.of("ppk_secret", "inline"));
		assertThat(parsed.parsePpk(secret)).isFalse();
		assertThat(parsed.parsePpk(object(Map.of("PPK", "inline")))).isFalse();
		JSONObject local = object(Map.of("ppk", "inline"));
		assertThat(parsed.parsePpk(object(Map.of("local", local)))).isFalse();
		assertThat(parsed.parsePpk(object(Map.of("remote", local)))).isFalse();
		assertThat(parsed.getPpkId()).isNull();
	}

	@Test
	public void testIdentifierLimits()
	{
		String longest = "x".repeat(128);
		assertThat(VpnProfile.isValidPpkId("!")).isTrue();
		assertThat(VpnProfile.isValidPpkId("A ~")).isTrue();
		assertThat(VpnProfile.isValidPpkId(longest)).isTrue();
		String[] invalid = {
			null, "", " x", "x ", "a\tb", "a\nb", "é", "x\177", longest + "x"
		};
		for (String id : invalid)
		{
			assertThat(VpnProfile.isValidPpkId(id)).isFalse();
		}
	}

	@Test
	public void testReimportPreservesLocalPolicy()
	{
		VpnProfile existing = new VpnProfile();
		ParsedVpnProfile parsed = new ParsedVpnProfile();
		assertThat(parsed.canReplacePpk(null)).isTrue();
		assertThat(parsed.canReplacePpk(existing)).isTrue();
		existing.setPpkId("original");
		assertThat(parsed.canReplacePpk(existing)).isFalse();
		parsed.setPpkId("different");
		assertThat(parsed.canReplacePpk(existing)).isFalse();
		parsed.setPpkId("original");
		assertThat(parsed.canReplacePpk(existing)).isTrue();
		parsed.setFlags(VpnProfile.FLAGS_PPK_OPTIONAL);
		assertThat(parsed.canReplacePpk(existing)).isFalse();
		existing.setFlags(VpnProfile.FLAGS_PPK_OPTIONAL);
		assertThat(parsed.canReplacePpk(existing)).isTrue();
		parsed.setFlags(0);
		assertThat(parsed.canReplacePpk(existing)).isTrue();
		existing.setReadOnly(true);
		assertThat(parsed.canReplacePpk(existing)).isFalse();
	}
}
