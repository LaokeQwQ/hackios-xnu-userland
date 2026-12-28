/* The capture worker and native open share the same cancellation state.
 * The standalone diagnostic has no worker and passes a null state.
 * Keep host fixtures on the same values: active is not a boolean. */
#ifndef ANNIBALE_CAMERA_STREAM_STATE_H
#define ANNIBALE_CAMERA_STREAM_STATE_H

#include <stdatomic.h>

enum camera_stream_state {
	CAM_STREAM_STOPPED = 0,
	CAM_STREAM_ACTIVE  = 2,
	CAM_STREAM_FAULTED = 3,
};

#endif
