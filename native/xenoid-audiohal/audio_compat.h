/*
 * Copyright (C) 2011 The Android Open Source Project
 * Copyright 2026
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#ifndef RAVEN_AUDIO_COMPAT_H
#define RAVEN_AUDIO_COMPAT_H

/* The NDK omits legacy libhardware audio headers. This is the Android 13
 * LP64 ABI subset, not a new interface. Definitions derive from:
 * https://android.googlesource.com/platform/hardware/libhardware/+/android-13.0.0_r1/include/hardware/hardware.h
 * https://android.googlesource.com/platform/hardware/libhardware/+/android-13.0.0_r1/include/hardware/audio.h
 * https://android.googlesource.com/platform/system/media/+/android-13.0.0_r1/audio/include/system/audio.h
 * https://android.googlesource.com/platform/system/media/+/android-13.0.0_r1/audio/include/system/audio-hal-enums.h
 * Unused structures are opaque; their pointers retain the complete vtable order.
 * This HAL deliberately implements device API 2.0: routing is set_parameters,
 * not API 3.x audio patches, mmap, offload, or hardware volume/effects.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#define HARDWARE_MODULE_TAG UINT32_C(0x48574d54)
#define HARDWARE_DEVICE_TAG UINT32_C(0x48574454)
#define HARDWARE_HAL_API_VERSION UINT16_C(0x0100)
#define AUDIO_MODULE_API_VERSION_0_1 UINT16_C(0x0001)
#define AUDIO_DEVICE_API_VERSION_2_0 UINT32_C(0x0200)
#define AUDIO_HARDWARE_MODULE_ID "audio"
#define AUDIO_HARDWARE_INTERFACE "audio_hw_if"
#define HAL_MODULE_INFO_SYM HMI

typedef uint32_t audio_channel_mask_t;
typedef uint32_t audio_format_t;
typedef uint32_t audio_devices_t;
typedef uint32_t audio_output_flags_t;
typedef uint32_t audio_input_flags_t;
typedef int32_t audio_io_handle_t;
typedef int32_t audio_mode_t;
typedef int32_t audio_source_t;
typedef int32_t audio_patch_handle_t;
typedef int32_t audio_port_handle_t;
typedef struct effect_interface_s **effect_handle_t;

#define AUDIO_FORMAT_DEFAULT UINT32_C(0)
#define AUDIO_FORMAT_PCM_16_BIT UINT32_C(1)
#define AUDIO_CHANNEL_NONE UINT32_C(0)
#define AUDIO_CHANNEL_OUT_STEREO UINT32_C(3)
#define AUDIO_CHANNEL_IN_MONO UINT32_C(0x10)
#define AUDIO_CHANNEL_IN_STEREO UINT32_C(0x0c)
#define AUDIO_DEVICE_NONE UINT32_C(0)
#define AUDIO_DEVICE_OUT_SPEAKER UINT32_C(2)
#define AUDIO_DEVICE_IN_BUILTIN_MIC UINT32_C(0x80000004)
#define AUDIO_OUTPUT_FLAG_PRIMARY UINT32_C(2)
#define AUDIO_OUTPUT_FLAG_FAST UINT32_C(4)
#define AUDIO_INPUT_FLAG_FAST UINT32_C(1)
#define AUDIO_MODE_NORMAL 0
#define AUDIO_MODE_COMMUNICATION_REDIRECT 6

struct hw_module_t;
struct hw_device_t;
typedef struct hw_module_methods_t {
    int (*open)(const struct hw_module_t *, const char *, struct hw_device_t **);
} hw_module_methods_t;
typedef struct hw_module_t {
    uint32_t tag;
    uint16_t module_api_version;
    uint16_t hal_api_version;
    const char *id;
    const char *name;
    const char *author;
    hw_module_methods_t *methods;
    void *dso;
    uint64_t reserved[25];
} hw_module_t;
typedef struct hw_device_t {
    uint32_t tag;
    uint32_t version;
    hw_module_t *module;
    uint64_t reserved[12];
    int (*close)(struct hw_device_t *);
} hw_device_t;

typedef struct __attribute__((aligned(8))) audio_offload_info {
    uint16_t version;
    uint16_t size;
    uint32_t sample_rate;
    audio_channel_mask_t channel_mask;
    audio_format_t format;
    int32_t stream_type;
    uint32_t bit_rate;
    int64_t duration_us;
    bool has_video;
    bool is_streaming;
    uint32_t bit_width;
    uint32_t offload_buffer_size;
    int32_t usage;
    int32_t encapsulation_mode;
    int32_t content_id;
    int32_t sync_id;
} audio_offload_info_t;
typedef struct __attribute__((aligned(8))) audio_config {
    uint32_t sample_rate;
    audio_channel_mask_t channel_mask;
    audio_format_t format;
    audio_offload_info_t offload_info;
    uint32_t frame_count;
} audio_config_t;

struct audio_microphone_coordinate { float x, y, z; };
struct audio_microphone_characteristic_t {
    char device_id[32];
    audio_port_handle_t id;
    audio_devices_t device;
    char address[32];
    int32_t channel_mapping[30];
    int32_t location;
    int32_t group;
    unsigned int index_in_the_group;
    float sensitivity;
    float max_spl;
    float min_spl;
    int32_t directionality;
    unsigned int num_frequency_responses;
    float frequency_responses[2][256];
    struct audio_microphone_coordinate geometric_location;
    struct audio_microphone_coordinate orientation;
};
struct audio_port;
struct audio_port_v7;
struct audio_port_config;
struct audio_mmap_buffer_info;
struct audio_mmap_position;
struct source_metadata;
struct source_metadata_v7;
struct sink_metadata;
struct sink_metadata_v7;
struct audio_playback_rate;
typedef int (*stream_callback_t)(int, void *, void *);
typedef int (*stream_event_callback_t)(int, void *, void *);
typedef void (*stream_latency_mode_callback_t)(int *, size_t, void *);

typedef struct audio_stream {
    uint32_t (*get_sample_rate)(const struct audio_stream *);
    int (*set_sample_rate)(struct audio_stream *, uint32_t);
    size_t (*get_buffer_size)(const struct audio_stream *);
    audio_channel_mask_t (*get_channels)(const struct audio_stream *);
    audio_format_t (*get_format)(const struct audio_stream *);
    int (*set_format)(struct audio_stream *, audio_format_t);
    int (*standby)(struct audio_stream *);
    int (*dump)(const struct audio_stream *, int);
    audio_devices_t (*get_device)(const struct audio_stream *);
    int (*set_device)(struct audio_stream *, audio_devices_t);
    int (*set_parameters)(struct audio_stream *, const char *);
    char *(*get_parameters)(const struct audio_stream *, const char *);
    int (*add_audio_effect)(const struct audio_stream *, effect_handle_t);
    int (*remove_audio_effect)(const struct audio_stream *, effect_handle_t);
} audio_stream_t;
typedef struct audio_stream_out {
    audio_stream_t common;
    uint32_t (*get_latency)(const struct audio_stream_out *);
    int (*set_volume)(struct audio_stream_out *, float, float);
    ssize_t (*write)(struct audio_stream_out *, const void *, size_t);
    int (*get_render_position)(const struct audio_stream_out *, uint32_t *);
    int (*get_next_write_timestamp)(const struct audio_stream_out *, int64_t *);
    int (*set_callback)(struct audio_stream_out *, stream_callback_t, void *);
    int (*pause)(struct audio_stream_out *);
    int (*resume)(struct audio_stream_out *);
    int (*drain)(struct audio_stream_out *, int);
    int (*flush)(struct audio_stream_out *);
    int (*get_presentation_position)(const struct audio_stream_out *, uint64_t *, struct timespec *);
    int (*start)(const struct audio_stream_out *);
    int (*stop)(const struct audio_stream_out *);
    int (*create_mmap_buffer)(const struct audio_stream_out *, int32_t, struct audio_mmap_buffer_info *);
    int (*get_mmap_position)(const struct audio_stream_out *, struct audio_mmap_position *);
    void (*update_source_metadata)(struct audio_stream_out *, const struct source_metadata *);
    int (*set_event_callback)(struct audio_stream_out *, stream_event_callback_t, void *);
    void (*update_source_metadata_v7)(struct audio_stream_out *, const struct source_metadata_v7 *);
    int (*get_dual_mono_mode)(struct audio_stream_out *, int *);
    int (*set_dual_mono_mode)(struct audio_stream_out *, int);
    int (*get_audio_description_mix_level)(struct audio_stream_out *, float *);
    int (*set_audio_description_mix_level)(struct audio_stream_out *, float);
    int (*get_playback_rate_parameters)(struct audio_stream_out *, struct audio_playback_rate *);
    int (*set_playback_rate_parameters)(struct audio_stream_out *, const struct audio_playback_rate *);
    int (*set_latency_mode)(struct audio_stream_out *, int);
    int (*get_recommended_latency_modes)(struct audio_stream_out *, int *, size_t *);
    int (*set_latency_mode_callback)(struct audio_stream_out *, stream_latency_mode_callback_t, void *);
} audio_stream_out_t;
typedef struct audio_stream_in {
    audio_stream_t common;
    int (*set_gain)(struct audio_stream_in *, float);
    ssize_t (*read)(struct audio_stream_in *, void *, size_t);
    uint32_t (*get_input_frames_lost)(struct audio_stream_in *);
    int (*get_capture_position)(const struct audio_stream_in *, int64_t *, int64_t *);
    int (*start)(const struct audio_stream_in *);
    int (*stop)(const struct audio_stream_in *);
    int (*create_mmap_buffer)(const struct audio_stream_in *, int32_t, struct audio_mmap_buffer_info *);
    int (*get_mmap_position)(const struct audio_stream_in *, struct audio_mmap_position *);
    int (*get_active_microphones)(const struct audio_stream_in *, struct audio_microphone_characteristic_t *, size_t *);
    int (*set_microphone_direction)(const struct audio_stream_in *, int);
    int (*set_microphone_field_dimension)(const struct audio_stream_in *, float);
    void (*update_sink_metadata)(struct audio_stream_in *, const struct sink_metadata *);
    void (*update_sink_metadata_v7)(struct audio_stream_in *, const struct sink_metadata_v7 *);
} audio_stream_in_t;
typedef struct audio_hw_device {
    hw_device_t common;
    uint32_t (*get_supported_devices)(const struct audio_hw_device *);
    int (*init_check)(const struct audio_hw_device *);
    int (*set_voice_volume)(struct audio_hw_device *, float);
    int (*set_master_volume)(struct audio_hw_device *, float);
    int (*get_master_volume)(struct audio_hw_device *, float *);
    int (*set_mode)(struct audio_hw_device *, audio_mode_t);
    int (*set_mic_mute)(struct audio_hw_device *, bool);
    int (*get_mic_mute)(const struct audio_hw_device *, bool *);
    int (*set_parameters)(struct audio_hw_device *, const char *);
    char *(*get_parameters)(const struct audio_hw_device *, const char *);
    size_t (*get_input_buffer_size)(const struct audio_hw_device *, const struct audio_config *);
    int (*open_output_stream)(struct audio_hw_device *, audio_io_handle_t, audio_devices_t,
                             audio_output_flags_t, struct audio_config *, struct audio_stream_out **,
                             const char *);
    void (*close_output_stream)(struct audio_hw_device *, struct audio_stream_out *);
    int (*open_input_stream)(struct audio_hw_device *, audio_io_handle_t, audio_devices_t,
                            struct audio_config *, struct audio_stream_in **, audio_input_flags_t,
                            const char *, audio_source_t);
    void (*close_input_stream)(struct audio_hw_device *, struct audio_stream_in *);
    int (*get_microphones)(const struct audio_hw_device *, struct audio_microphone_characteristic_t *, size_t *);
    int (*dump)(const struct audio_hw_device *, int);
    int (*set_master_mute)(struct audio_hw_device *, bool);
    int (*get_master_mute)(struct audio_hw_device *, bool *);
    int (*create_audio_patch)(struct audio_hw_device *, unsigned int, const struct audio_port_config *,
                              unsigned int, const struct audio_port_config *, audio_patch_handle_t *);
    int (*release_audio_patch)(struct audio_hw_device *, audio_patch_handle_t);
    int (*get_audio_port)(struct audio_hw_device *, struct audio_port *);
    int (*set_audio_port_config)(struct audio_hw_device *, const struct audio_port_config *);
    int (*add_device_effect)(struct audio_hw_device *, audio_port_handle_t, effect_handle_t);
    int (*remove_device_effect)(struct audio_hw_device *, audio_port_handle_t, effect_handle_t);
    int (*get_audio_port_v7)(struct audio_hw_device *, struct audio_port_v7 *);
    int (*set_device_connected_state_v7)(struct audio_hw_device *, struct audio_port_v7 *, bool);
} audio_hw_device_t;

#if !defined(__LP64__)
#error "The Raven audio HAL requires the Android 13 LP64 ABI"
#endif
_Static_assert(sizeof(hw_module_t) == 248, "hw_module_t ABI");
_Static_assert(sizeof(hw_device_t) == 120, "hw_device_t ABI");
_Static_assert(sizeof(audio_offload_info_t) == 64, "audio_offload_info_t ABI");
_Static_assert(sizeof(audio_config_t) == 88, "audio_config_t ABI");
_Static_assert(offsetof(audio_config_t, offload_info) == 16, "offload_info ABI");
_Static_assert(offsetof(audio_config_t, frame_count) == 80, "frame_count ABI");
_Static_assert(sizeof(audio_stream_t) == 112, "audio_stream_t ABI");
_Static_assert(sizeof(audio_stream_out_t) == 328, "audio_stream_out_t ABI");
_Static_assert(sizeof(audio_stream_in_t) == 216, "audio_stream_in_t ABI");
_Static_assert(sizeof(audio_hw_device_t) == 336, "audio_hw_device_t ABI");
_Static_assert(sizeof(struct audio_microphone_characteristic_t) == 2296, "microphone ABI");
_Static_assert(offsetof(audio_hw_device_t, open_output_stream) == 208, "open_output_stream ABI");
_Static_assert(offsetof(audio_hw_device_t, open_input_stream) == 224, "open_input_stream ABI");
_Static_assert(offsetof(audio_hw_device_t, get_microphones) == 240, "get_microphones ABI");
_Static_assert(offsetof(audio_stream_out_t, write) == 128, "write ABI");
_Static_assert(offsetof(audio_stream_out_t, get_presentation_position) == 192, "presentation ABI");
_Static_assert(offsetof(audio_stream_in_t, read) == 120, "read ABI");
_Static_assert(offsetof(audio_stream_in_t, get_capture_position) == 136, "capture ABI");
#endif
