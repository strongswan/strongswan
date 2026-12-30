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

package org.strongswan.android.logic;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.Test;
import org.strongswan.android.data.VpnProfile;

import java.util.UUID;

public class PpkTest
{
	private final VpnProfile mProfile = new VpnProfile();
	private final String mUuid = mProfile.getUUID().toString();

	private Ppk parse(CharSequence hex)
	{
		mProfile.setPpkId("test");
		return Ppk.parse(mUuid, "test", true, hex, false);
	}

	@Test
	public void testDecodeAndConsume()
	{
		Ppk ppk = parse(new StringBuilder("00ffAa55".repeat(8)));
		byte[] bytes = ppk.take(mProfile);
		assertThat(bytes).hasSize(32).startsWith(0, 255, 170, 85);
		assertThat(ppk.take(mProfile)).isNull();
		assertThat(parse("aa".repeat(64)).take(mProfile)).hasSize(64);
	}

	@Test
	public void testRejectInvalidKeys()
	{
		String valid = "ab".repeat(32);
		String[] invalid = {
			"", "12", "aa".repeat(31), valid + "1", "ab".repeat(65),
			"0x" + valid, valid + "  ", valid + "ff\n\n", valid + "ffxx",
			valid + "０１"
		};
		for (String bad : invalid)
		{
			assertThat(parse(bad)).isNull();
		}
		assertThat(Ppk.parse(mUuid, null, true, valid, false)).isNull();
		assertThat(Ppk.parse(null, "test", true, valid, true)).isNull();
	}

	@Test
	public void testChangedProfile()
	{
		Ppk ppk = parse("ab".repeat(32));
		VpnProfile changed = mProfile.clone();
		changed.setUUID(UUID.randomUUID());
		assertThat(ppk.take(changed)).isNull();
		assertThat(ppk.take(mProfile)).isNull();
		ppk = parse("ab".repeat(32));
		mProfile.setPpkId("other");
		assertThat(ppk.take(mProfile)).isNull();
		ppk = parse("ab".repeat(32));
		mProfile.setFlags(VpnProfile.FLAGS_PPK_OPTIONAL);
		assertThat(ppk.take(mProfile)).isNull();
	}

	@Test
	public void testOptionalAndExpired()
	{
		mProfile.setPpkId("test");
		mProfile.setFlags(VpnProfile.FLAGS_PPK_OPTIONAL);
		Ppk ppk = Ppk.parse(mUuid, "test", false, "5A".repeat(32), true);
		assertThat(ppk.isRemembered()).isTrue();
		assertThat(ppk.take(mProfile)).hasSize(32);
		ppk = Ppk.parse(mUuid, "test", false, "5A".repeat(32), false);
		assertThat(ppk.isRemembered()).isFalse();
		ppk.close();
		assertThat(ppk.take(mProfile)).isNull();
	}
}
