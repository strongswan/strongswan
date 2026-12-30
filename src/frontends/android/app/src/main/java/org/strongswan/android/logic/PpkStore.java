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

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.widget.Toast;

import org.strongswan.android.R;
import org.strongswan.android.data.VpnProfile;
import org.strongswan.android.data.VpnProfileSqlDataSource;

import java.io.DataInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.Objects;
import java.util.UUID;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Device-local PPK storage. Only an authenticated ciphertext leaves the
 * connection thread. The wrapping key stays in Android Keystore.
 */
public final class PpkStore
{
	private static final String KEYSTORE = "AndroidKeyStore";
	private static final String ALIAS = "org.strongswan.android.ppk.v1";
	private static final String CIPHER = "AES/GCM/NoPadding";
	private static final byte VERSION = 1;
	private static final int IV_BYTES = 12, TAG_BYTES = 16;
	private static final int OVERHEAD = 1 + IV_BYTES + TAG_BYTES;

	private final UUID mUuid;
	private final UUID mPrevious;
	private final UUID mRef;
	private final String mExpected;
	private final byte[] mRecord;

	private PpkStore(VpnProfile profile, byte[] ppk)
		throws GeneralSecurityException, IOException
	{
		mUuid = profile.getUUID();
		mPrevious = profile.getPpkRef();
		mRef = UUID.randomUUID();
		String binding = binding(profile);
		mExpected = binding + mPrevious;
		mRecord = encrypt(wrappingKey(true), binding + mRef, ppk);
	}

	private static Object[] fields(VpnProfile profile)
	{
		return new Object[]{VERSION, profile.getId(), profile.getUUID(),
			profile.getPpkId(), profile.isPpkRequired(), profile.getGateway(),
			profile.getPort(), profile.getRemoteId(),
			profile.getCertificateAlias(), profile.getVpnType() == null ?
				null : profile.getVpnType().getIdentifier(),
			profile.getLocalId(), profile.getUsername(),
			profile.getUserCertificateAlias()};
	}

	/* Distinguish null, empty and embedded delimiters by length. */
	private static String binding(VpnProfile profile)
	{
		StringBuilder result = new StringBuilder();
		for (Object field : fields(profile))
		{
			String value = field == null ? "" : field.toString();
			result.append(field == null ? -1 : value.length())
				.append(':').append(value);
		}
		return result.toString();
	}

	public static boolean sameBinding(VpnProfile first, VpnProfile second)
	{
		return Arrays.equals(fields(first), fields(second));
	}

	static boolean matches(VpnProfile first, VpnProfile second)
	{
		return Objects.equals(first.getPpkRef(), second.getPpkRef()) &&
			   sameBinding(first, second);
	}

	/** Pin each request to the selected credential as well as the profile. */
	public static String requestBinding(VpnProfile profile)
	{
		return binding(profile) + profile.getPpkRef();
	}

	private static File file(Context context, UUID ref)
	{
		File dir = new File(context.getNoBackupFilesDir(), "ppk");
		return new File(dir, ref.toString());
	}

	/**
	 * The database no longer references this immutable file. A failed unlink
	 * cannot make it usable again, even if old settings are restored.
	 */
	public static void discard(UUID ref)
	{
		StrongSwanApplication app = StrongSwanApplication.getInstance();
		app.getExecutor().execute(() -> remove(app, ref, true));
	}

	private static void remove(StrongSwanApplication app, UUID ref,
							   boolean retry)
	{
		try
		{
			File record = file(app, ref);
			if (record.delete() || !record.exists())
			{
				return;
			}
		}
		catch (SecurityException e)
		{
			/* Handle access failures like a failed unlink below. */
		}
		if (retry)
		{
			Runnable task = () -> remove(app, ref, false);
			app.getHandler().postDelayed(() -> app.getExecutor().execute(task),
										 1000);
		}
		else
		{
			app.getHandler().post(() -> Toast.makeText(app,
				R.string.error_ppk_delete, Toast.LENGTH_LONG).show());
		}
	}

	/* Only the single connection thread accesses Android Keystore. */
	private static SecretKey wrappingKey(boolean create)
		throws GeneralSecurityException, IOException
	{
		KeyStore store = KeyStore.getInstance(KEYSTORE);
		store.load(null);
		SecretKey key = (SecretKey)store.getKey(ALIAS, null);
		if (key == null && create)
		{
			KeyGenerator generator = KeyGenerator.getInstance(
									KeyProperties.KEY_ALGORITHM_AES, KEYSTORE);
			generator.init(new KeyGenParameterSpec.Builder(ALIAS,
				KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
				.setKeySize(256)
				.setBlockModes(KeyProperties.BLOCK_MODE_GCM)
				.setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
				.build());
			key = generator.generateKey();
		}
		if (key == null)
		{
			throw new GeneralSecurityException("PPK wrapping key unavailable");
		}
		return key;
	}

	static byte[] encrypt(SecretKey key, String binding, byte[] ppk)
		throws GeneralSecurityException
	{
		Cipher cipher = Cipher.getInstance(CIPHER);
		cipher.init(Cipher.ENCRYPT_MODE, key);
		byte[] iv = cipher.getIV();
		if (iv.length != IV_BYTES || ppk.length < 32 || ppk.length > 64)
		{
			throw new GeneralSecurityException("Invalid PPK record size");
		}
		cipher.updateAAD(binding.getBytes(StandardCharsets.UTF_8));
		return ByteBuffer.allocate(OVERHEAD + ppk.length).put(VERSION)
			.put(iv).put(cipher.doFinal(ppk)).array();
	}

	static byte[] decrypt(SecretKey key, String binding, byte[] record)
		throws GeneralSecurityException
	{
		if (record.length < OVERHEAD + 32 || record.length > OVERHEAD + 64 ||
			record[0] != VERSION)
		{
			throw new GeneralSecurityException("Invalid PPK record");
		}
		Cipher cipher = Cipher.getInstance(CIPHER);
		GCMParameterSpec spec = new GCMParameterSpec(TAG_BYTES * 8,
													 record, 1, IV_BYTES);
		cipher.init(Cipher.DECRYPT_MODE, key, spec);
		cipher.updateAAD(binding.getBytes(StandardCharsets.UTF_8));
		int offset = 1 + IV_BYTES;
		return cipher.doFinal(record, offset, record.length - offset);
	}

	static byte[] load(Context context, VpnProfile profile)
		throws GeneralSecurityException, IOException
	{
		if (profile.getPpkRef() == null)
		{
			throw new IOException("Missing PPK reference");
		}
		File record = file(context, profile.getPpkRef());
		byte[] data;
		try (DataInputStream in = new DataInputStream(
									new FileInputStream(record)))
		{
			long size = record.length();
			if (size < OVERHEAD + 32 || size > OVERHEAD + 64)
			{
				throw new IOException("Invalid PPK record size");
			}
			data = new byte[(int)size];
			in.readFully(data);
		}
		return decrypt(wrappingKey(false), requestBinding(profile), data);
	}

	/** Encrypt before JNI takes the key. Wait for confirmation to save it. */
	static PpkStore prepare(VpnProfile profile, byte[] ppk)
		throws GeneralSecurityException, IOException
	{
		return new PpkStore(profile, ppk);
	}

	/**
	 * Write a new file before publishing its reference. Each writer owns a
	 * unique path so readers never need to wait for encryption or sync().
	 */
	UUID commit(Context context, VpnProfileSqlDataSource profiles)
		throws IOException
	{
		File record = file(context, mRef);
		File dir = record.getParentFile();
		if ((!dir.isDirectory() && !dir.mkdirs() && !dir.isDirectory()) ||
			!record.createNewFile())
		{
			throw new IOException("Could not create PPK record");
		}
		boolean saved = false;
		try
		{
			try (FileOutputStream out = new FileOutputStream(record))
			{
				out.write(mRecord);
				out.getFD().sync();
			}
			saved = profiles.savePpk(mUuid, mExpected, mRef);
		}
		finally
		{
			if (!saved)
			{
				discard(mRef);
			}
		}
		if (saved && mPrevious != null)
		{
			discard(mPrevious);
		}
		return saved ? mRef : null;
	}
}
