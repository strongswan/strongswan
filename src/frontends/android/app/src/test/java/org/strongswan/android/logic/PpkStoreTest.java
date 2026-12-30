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
import static org.junit.Assert.assertThrows;

import org.junit.Before;
import org.junit.Test;
import org.strongswan.android.data.VpnProfile;
import org.strongswan.android.data.VpnType;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.UUID;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

public class PpkStoreTest
{
	private final VpnProfile mProfile = new VpnProfile();
	private final byte[] mPpk = new byte[32];
	private SecretKey mKey;
	private String mBinding;
	private byte[] mRecord;

	@Before
	public void setUp() throws GeneralSecurityException
	{
		mProfile.setId(1);
		mProfile.setPpkId("test");
		mProfile.setPpkRef(UUID.randomUUID());
		mProfile.setGateway("gateway.example");
		mProfile.setVpnType(VpnType.IKEV2_EAP);
		new SecureRandom().nextBytes(mPpk);
		KeyGenerator generator = KeyGenerator.getInstance("AES");
		generator.init(256);
		mKey = generator.generateKey();
		mBinding = PpkStore.requestBinding(mProfile);
		mRecord = PpkStore.encrypt(mKey, mBinding, mPpk);
	}

	@Test
	public void roundTrip() throws GeneralSecurityException
	{
		assertThat(PpkStore.decrypt(mKey, mBinding, mRecord)).isEqualTo(mPpk);
		assertThat(PpkStore.encrypt(mKey, mBinding, mPpk))
			.isNotEqualTo(mRecord);
		byte[] longest = new byte[64];
		byte[] record = PpkStore.encrypt(mKey, mBinding, longest);
		assertThat(PpkStore.decrypt(mKey, mBinding, record)).isEqualTo(longest);
	}

	@Test
	public void rejectDamagedRecords()
	{
		for (int offset : new int[]{0, 1, 13, mRecord.length - 1})
		{
			byte[] changed = mRecord.clone();
			changed[offset] ^= 1;
			assertThrows(GeneralSecurityException.class,
					 () -> PpkStore.decrypt(mKey, mBinding, changed));
		}
		for (int len : new int[]{0, 60, 94})
		{
			byte[] invalid = Arrays.copyOf(mRecord, len);
			assertThrows(GeneralSecurityException.class,
					 () -> PpkStore.decrypt(mKey, mBinding, invalid));
		}
	}

	@Test
	public void rejectAnotherDeviceKey() throws GeneralSecurityException
	{
		SecretKey other = KeyGenerator.getInstance("AES").generateKey();
		assertThrows(GeneralSecurityException.class,
					 () -> PpkStore.decrypt(other, mBinding, mRecord));
	}

	private void assertRejected(VpnProfile profile)
	{
		assertThat(PpkStore.sameBinding(mProfile, profile)).isFalse();
		String binding = PpkStore.requestBinding(profile);
		assertThrows(GeneralSecurityException.class,
					 () -> PpkStore.decrypt(mKey, binding, mRecord));
	}

	@Test
	public void rejectReassignedCredentials()
	{
		VpnProfile other = mProfile.clone();
		other.setUUID(UUID.randomUUID());
		assertRejected(other);
		other = mProfile.clone();
		other.setId(2);
		assertRejected(other);
		other = mProfile.clone();
		other.setPpkId("other");
		assertRejected(other);
		other = mProfile.clone();
		other.setFlags(VpnProfile.FLAGS_PPK_OPTIONAL);
		assertRejected(other);
		other = mProfile.clone();
		other.setGateway("another.example");
		assertRejected(other);
		other = mProfile.clone();
		other.setRemoteId("new.example");
		assertRejected(other);
		other = mProfile.clone();
		other.setCertificateAlias("another-ca");
		assertRejected(other);
		other = mProfile.clone();
		other.setUsername("other");
		assertRejected(other);
	}

	private void rejectOldRecord(UUID ref)
	{
		VpnProfile changed = mProfile.clone();
		changed.setPpkRef(ref);
		assertThat(PpkStore.sameBinding(mProfile, changed)).isTrue();
		assertThat(PpkStore.matches(mProfile, changed)).isFalse();
		assertThrows(GeneralSecurityException.class, () ->
			PpkStore.decrypt(mKey, PpkStore.requestBinding(changed), mRecord));
	}

	@Test
	public void rejectOldRecordAfterForget()
	{
		rejectOldRecord(null);
	}

	@Test
	public void rejectOldRecordAfterReplacement()
	{
		rejectOldRecord(UUID.randomUUID());
	}

	@Test
	public void preserveCosmeticChanges() throws GeneralSecurityException
	{
		VpnProfile renamed = mProfile.clone();
		renamed.setName("New name");
		renamed.setMTU(1300);
		assertThat(PpkStore.sameBinding(mProfile, renamed)).isTrue();
		String binding = PpkStore.requestBinding(renamed);
		assertThat(PpkStore.decrypt(mKey, binding, mRecord)).isEqualTo(mPpk);
	}
}
