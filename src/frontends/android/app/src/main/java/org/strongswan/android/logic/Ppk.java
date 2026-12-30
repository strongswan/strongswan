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

import org.strongswan.android.data.VpnProfile;

import java.util.Arrays;

/**
 * One-shot credential for a specific connection request. Never attach key
 * bytes to a profile, an intent, or saved instance state.
 */
public final class Ppk implements AutoCloseable
{
	private final String mUuid, mId;
	private final boolean mRequired;
	private final boolean mRemember;
	private byte[] mKey;

	private Ppk(String uuid, String id, boolean required, byte[] key,
				boolean remember)
	{
		mUuid = uuid;
		mId = id;
		mRequired = required;
		mKey = key;
		mRemember = remember;
	}

	/**
	 * Whether the user asked to save this key after successful negotiation.
	 */
	public boolean isRemembered()
	{
		return mRemember;
	}

	/**
	 * Decode 32 to 64 bytes directly from the password field. Avoid creating
	 * an immutable String containing the key or accepting partial input.
	 */
	public static Ppk parse(String uuid, String id, boolean required,
							CharSequence hex, boolean remember)
	{
		int len = hex.length();
		if (uuid == null || !VpnProfile.isValidPpkId(id) ||
			len < 64 || len > 128 || (len & 1) != 0)
		{
			return null;
		}
		byte[] key = new byte[len / 2];
		for (int i = 0; i < len; i++)
		{
			char c = hex.charAt(i);
			int digit = Character.digit(c, 16);
			if (c > 127 || digit < 0)
			{
				Arrays.fill(key, (byte)0);
				return null;
			}
			key[i / 2] = (byte)((key[i / 2] << 4) | digit);
		}
		return new Ppk(uuid, id, required, key, remember);
	}

	/**
	 * Check the freshly loaded profile against the prompt before handing
	 * ownership of the key to the caller, who must wipe it after use.
	 */
	synchronized byte[] take(VpnProfile profile)
	{
		if (!mUuid.equals(profile.getUUID().toString()) ||
			!mId.equals(profile.getPpkId()) ||
			mRequired != profile.isPpkRequired())
		{
			close();
			return null;
		}
		byte[] key = mKey;
		mKey = null;
		return key;
	}

	@Override
	public synchronized void close()
	{
		if (mKey != null)
		{
			Arrays.fill(mKey, (byte)0);
			mKey = null;
		}
	}
}
