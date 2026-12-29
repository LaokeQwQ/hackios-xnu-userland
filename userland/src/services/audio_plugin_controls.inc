/*
 * Built-in speaker and receiver volume/mute controls for AnnibaleAudio.driver (included by audio_plugin.c).
 *
 * CoreAudio's HALS_PlugInControl exposes mute controls returned in kAudioObjectPropertyControlList
 * via kAudioMuteControlClassID ('mute'), base class kAudioBooleanControlClassID ('togl'), and
 * kAudioBooleanControlPropertyValue ('bcvl'). Keeping both device-level ('mute'/'volm'/'vold') and
 * child control objects synchronized lets VirtualAudio and CoreAudio mute or scale either path
 * without disturbing OBJECT_RECEIVER's element 3 ('prec') / non-receiver element (1, 2, 4, 5) fence.
 */

static Float32
scalar_to_db(Float32 scalar)
{
	if (isnan(scalar)) {
		return (Float32)(-VOLUME_RANGE_DB);
	}
	scalar = scalar < 0 ? 0 : scalar > 1 ? 1 : scalar;
	return (Float32)(-VOLUME_RANGE_DB * (1.0 - scalar));
}

static Float32
db_to_scalar(Float32 db)
{
	if (isnan(db)) {
		return 0.0f;
	}
	Float32 scalar = (Float32)(1.0 + db / VOLUME_RANGE_DB);

	return scalar < 0 ? 0 : scalar > 1 ? 1 : scalar;
}

static inline bool
audio_is_volume_control(AudioObjectID object)
{
	return object == OBJECT_SPEAKER_VOLUME || object == OBJECT_RECEIVER_VOLUME;
}

static inline bool
audio_is_mute_control(AudioObjectID object)
{
	return object == OBJECT_SPEAKER_MUTE || object == OBJECT_RECEIVER_MUTE;
}

static void
audio_volume_control_property(AudioObjectID object, UInt32 selector, struct value *v)
{
	bool receiver = object == OBJECT_RECEIVER_VOLUME;
	Float32 level = receiver ? receiver_volume : volume;

	switch (selector) {
	case kAudioObjectPropertyBaseClass:
		v->u.words[0] = kAudioLevelControlClassID;
		v->size = sizeof(UInt32);
		break;
	case kAudioObjectPropertyClass:
		v->u.words[0] = kAudioVolumeControlClassID;
		v->size = sizeof(UInt32);
		break;
	case kAudioObjectPropertyOwner:
		v->u.words[0] = receiver ? OBJECT_RECEIVER : OBJECT_SPEAKER;
		v->size = sizeof(UInt32);
		break;
	case kAudioObjectPropertyOwnedObjects:
		v->empty = true;
		break;
	case kAudioControlPropertyScope:
		v->u.words[0] = kAudioObjectPropertyScopeOutput;
		v->size = sizeof(UInt32);
		break;
	case kAudioControlPropertyElement:
		v->u.words[0] = 0;
		v->size = sizeof(UInt32);
		break;
	case kAudioLevelControlPropertyScalarValue:
		v->u.decimal = level;
		v->size = sizeof(Float32);
		break;
	case kAudioLevelControlPropertyDecibelValue:
		v->u.decimal = scalar_to_db(level);
		v->size = sizeof(Float32);
		break;
	case kAudioLevelControlPropertyDecibelRange:
		v->u.range.mMinimum = -VOLUME_RANGE_DB;
		v->u.range.mMaximum = 0;
		v->size = sizeof(AudioValueRange);
		break;
	case kAudioLevelControlPropertyConvertScalarToDecibels:
	case kAudioLevelControlPropertyConvertDecibelsToScalar:
		v->u.decimal = 0;       /* converts in place in get_property_data() */
		v->size = sizeof(Float32);
		break;
	}
}

static void
audio_mute_control_property(AudioObjectID object, UInt32 selector, struct value *v)
{
	bool receiver = object == OBJECT_RECEIVER_MUTE;
	UInt32 muted = receiver ? receiver_muted : speaker_muted;

	switch (selector) {
	case kAudioObjectPropertyBaseClass:
		v->u.words[0] = kAudioBooleanControlClassID;
		v->size = sizeof(UInt32);
		break;
	case kAudioObjectPropertyClass:
		v->u.words[0] = kAudioMuteControlClassID;
		v->size = sizeof(UInt32);
		break;
	case kAudioObjectPropertyOwner:
		v->u.words[0] = receiver ? OBJECT_RECEIVER : OBJECT_SPEAKER;
		v->size = sizeof(UInt32);
		break;
	case kAudioObjectPropertyOwnedObjects:
		v->empty = true;
		break;
	case kAudioControlPropertyScope:
		v->u.words[0] = kAudioObjectPropertyScopeOutput;
		v->size = sizeof(UInt32);
		break;
	case kAudioControlPropertyElement:
		v->u.words[0] = 0;
		v->size = sizeof(UInt32);
		break;
	case kAudioBooleanControlPropertyValue:
		v->u.words[0] = muted;
		v->size = sizeof(UInt32);
		break;
	}
}

static OSStatus
audio_set_volume_value(bool receiver, UInt32 selector, UInt32 size, const void *data)
{
	AudioObjectPropertyAddress changed[2] = {
		{ kAudioLevelControlPropertyScalarValue, kAudioObjectPropertyScopeGlobal, 0 },
		{ kAudioLevelControlPropertyDecibelValue, kAudioObjectPropertyScopeGlobal, 0 },
	};
	Float32 wanted;

	if (size != sizeof(Float32)) {
		return kAudioHardwareBadPropertySizeError;
	}
	wanted = *(const Float32 *)data;
	if (isnan(wanted)) {
		return kAudioHardwareIllegalOperationError;
	}
	wanted = (selector == kAudioLevelControlPropertyDecibelValue ||
	    selector == kAudioDevicePropertyVolumeDecibels) ? db_to_scalar(wanted) :
	    wanted < 0 ? 0 : wanted > 1 ? 1 : wanted;
	uint32_t route = receiver ? ANNIBALE_AUDIO_ROUTE_RECEIVER : ANNIBALE_AUDIO_ROUTE_SPEAKER;
	pthread_mutex_lock(&lock);
	Float32 previous = receiver ? receiver_volume : volume;
	bool did_change = wanted != previous;
	if (did_change) {
		if (receiver) {
			receiver_volume = wanted;
		} else {
			volume = wanted;
		}
		gain_dirty[route] = true;
	}
	pthread_mutex_unlock(&lock);
	speaker_update_gain(route);
	if (did_change && host != NULL) {
		AudioObjectPropertyAddress dev_changed[6] = {
			{ kAudioDevicePropertyVolumeScalar, kAudioObjectPropertyScopeOutput, 0 },
			{ PROP_VIRTUAL_MASTER_VOL, kAudioObjectPropertyScopeOutput, 0 },
			{ kAudioDevicePropertyVolumeDecibels, kAudioObjectPropertyScopeOutput, 0 },
			{ kAudioDevicePropertyVolumeScalar, kAudioObjectPropertyScopeOutput, RECEIVER_ELEMENT },
			{ PROP_VIRTUAL_MASTER_VOL, kAudioObjectPropertyScopeOutput, RECEIVER_ELEMENT },
			{ kAudioDevicePropertyVolumeDecibels, kAudioObjectPropertyScopeOutput, RECEIVER_ELEMENT },
		};
		host->PropertiesChanged(host, receiver ? OBJECT_RECEIVER_VOLUME : OBJECT_SPEAKER_VOLUME, 2, changed);
		host->PropertiesChanged(host, receiver ? OBJECT_RECEIVER : OBJECT_SPEAKER, receiver ? 6 : 3, dev_changed);
	}
	return 0;
}

static OSStatus
audio_set_mute_value(bool receiver, UInt32 size, const void *data)
{
	AudioObjectPropertyAddress ctrl_changed = {
		kAudioBooleanControlPropertyValue, kAudioObjectPropertyScopeGlobal, 0
	};
	AudioObjectPropertyAddress mute_changed[2] = {
		{ kAudioDevicePropertyMute, kAudioObjectPropertyScopeOutput, 0 },
		{ kAudioDevicePropertyMute, kAudioObjectPropertyScopeOutput, RECEIVER_ELEMENT },
	};
	UInt32 muted;

	if (size != sizeof(UInt32)) {
		return kAudioHardwareBadPropertySizeError;
	}
	muted = *(const UInt32 *)data != 0 ? 1u : 0u;
	uint32_t route = receiver ? ANNIBALE_AUDIO_ROUTE_RECEIVER : ANNIBALE_AUDIO_ROUTE_SPEAKER;
	pthread_mutex_lock(&lock);
	UInt32 previous = receiver ? receiver_muted : speaker_muted;
	bool changed = muted != previous;
	if (changed) {
		if (receiver) {
			receiver_muted = muted;
		} else {
			speaker_muted = muted;
		}
		gain_dirty[route] = true;
	}
	pthread_mutex_unlock(&lock);
	speaker_update_gain(route);
	if (changed && host != NULL) {
		host->PropertiesChanged(host, receiver ? OBJECT_RECEIVER_MUTE : OBJECT_SPEAKER_MUTE, 1, &ctrl_changed);
		host->PropertiesChanged(host, receiver ? OBJECT_RECEIVER : OBJECT_SPEAKER, receiver ? 2 : 1, mute_changed);
	}
	return 0;
}
