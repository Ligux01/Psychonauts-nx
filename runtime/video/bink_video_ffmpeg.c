/* Bink pictures through FFmpeg: libavformat reads the file and libavcodec's Bink decoder
 * produces the luma and chroma planes.
 *
 * The conversion to blue, green, red is Bink's own, not a generic one. It was recovered
 * from pictures the game's binkw32.dll produced (tools/windows/capture_bink_reference.py):
 * each chroma sample serves its 2x2 block of pixels, and with d = sample - 128,
 *
 *     luma  = max(0, 1.16438 * (Y - 16))        red   = luma + 1.595 * dV
 *     blue  = luma + 2.017 * dU                 green = luma - 0.391 * dU - 0.813 * dV
 *
 * every product truncated toward zero on its own, the sums clamped to 0..255. This gives the
 * DLL's output byte for byte on every colour that occurs in the reference pictures (19,025
 * distinct ones). Colours outside those were not compared. */
#include "bink_video.h"
#include <libavcodec/avcodec.h>
#include <libavformat/avformat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct PsychBinkVideo {
    AVFormatContext *format;
    AVCodecContext *codec;
    AVFrame *frame;
    AVPacket *packet;
    int stream;
    int have_picture;
    int converted_stale; /* the decoded picture is not yet in `converted` (a skipped picture never is) */
    int draining;
    unsigned char *converted; /* width * 4 bytes per row, height rows */
};

/* FFmpeg reads "name:" at the start of a path as a protocol, and the Switch's paths start with
 * "sdmc:" (hardware v15, 2026-11-20: "cannot open the movie"). "file:" names the plain file
 * protocol, which opens the rest of the string as it is, on every platform. */
static int open_movie_file(AVFormatContext **format, const char *path) {
    char url[1024];
    if (snprintf(url, sizeof url, "file:%s", path) >= (int)sizeof url) return -1;
    return avformat_open_input(format, url, NULL, NULL);
}

int psych_bink_video_available(void) {
    return 1;
}

static PsychBinkVideo *fail(PsychBinkVideo *video, char *why, size_t why_size, const char *text) {
    if (why && why_size) snprintf(why, why_size, "%s", text);
    psych_bink_video_close(video);
    return NULL;
}

PsychBinkVideo *psych_bink_video_open(const char *path, char *why, size_t why_size) {
    PsychBinkVideo *video = calloc(1, sizeof *video);
    if (!video) return fail(video, why, why_size, "out of memory");
    video->stream = -1;
    if (open_movie_file(&video->format, path) < 0) return fail(video, why, why_size, "cannot open the movie");
    if (avformat_find_stream_info(video->format, NULL) < 0) return fail(video, why, why_size, "no stream information");
    for (unsigned i = 0; i < video->format->nb_streams && video->stream < 0; i++) {
        if (video->format->streams[i]->codecpar->codec_id == AV_CODEC_ID_BINKVIDEO) video->stream = (int)i;
    }
    if (video->stream < 0) return fail(video, why, why_size, "no Bink video stream");
    const AVCodecParameters *parameters = video->format->streams[video->stream]->codecpar;
    const AVCodec *decoder = avcodec_find_decoder(AV_CODEC_ID_BINKVIDEO);
    if (!decoder) return fail(video, why, why_size, "FFmpeg was built without the Bink decoder");
    video->codec = avcodec_alloc_context3(decoder);
    if (!video->codec || avcodec_parameters_to_context(video->codec, parameters) < 0 ||
        avcodec_open2(video->codec, decoder, NULL) < 0)
        return fail(video, why, why_size, "cannot start the Bink decoder");
    video->frame = av_frame_alloc();
    video->packet = av_packet_alloc();
    video->converted = malloc((size_t)video->codec->width * 4u * (size_t)video->codec->height);
    if (!video->frame || !video->packet || !video->converted) return fail(video, why, why_size, "out of memory");
    return video;
}

static int luma_table[256], red_table[256], blue_table[256], green_u_table[256], green_v_table[256];
static int tables_ready;

/* Integer division truncates toward zero, as the conversion requires. */
static void build_tables(void) {
    for (int value = 0; value < 256; value++) {
        const int luma = 116438 * (value - 16) / 100000;
        const int d = value - 128;
        luma_table[value] = luma < 0 ? 0 : luma;
        red_table[value] = 1595 * d / 1000;
        blue_table[value] = 2017 * d / 1000;
        green_u_table[value] = 391 * d / 1000;
        green_v_table[value] = 813 * d / 1000;
    }
    tables_ready = 1;
}

static unsigned char clamp_byte(int value) {
    return (unsigned char)(value < 0 ? 0 : value > 255 ? 255 : value);
}

/* Converts the decoded planes (4:2:0) to rows of blue, green, red, 0. */
static int convert(PsychBinkVideo *video) {
    const int width = video->codec->width, height = video->codec->height;
    const AVFrame *frame = video->frame;
    if (frame->format != AV_PIX_FMT_YUV420P || frame->width != width || frame->height != height) return 0;
    if (!tables_ready) build_tables();
    for (int y = 0; y < height; y++) {
        const uint8_t *luma = frame->data[0] + (ptrdiff_t)y * frame->linesize[0];
        const uint8_t *chroma_u = frame->data[1] + (ptrdiff_t)(y / 2) * frame->linesize[1];
        const uint8_t *chroma_v = frame->data[2] + (ptrdiff_t)(y / 2) * frame->linesize[2];
        unsigned char *out = video->converted + (size_t)y * (size_t)width * 4u;
        for (int x = 0; x < width; x++) {
            const int base = luma_table[luma[x]];
            const int u = chroma_u[x / 2], v = chroma_v[x / 2];
            out[0] = clamp_byte(base + blue_table[u]);
            out[1] = clamp_byte(base - green_u_table[u] - green_v_table[v]);
            out[2] = clamp_byte(base + red_table[v]);
            out[3] = 0;
            out += 4;
        }
    }
    return 1;
}

int psych_bink_video_decode_next(PsychBinkVideo *video) {
    if (!video) return 0;
    for (;;) {
        const int received = avcodec_receive_frame(video->codec, video->frame);
        if (received == 0) {
            /* Converted when copied: pictures skipped to keep up with the sound never are. */
            video->have_picture = video->converted_stale = 1;
            return 1;
        }
        if (received != AVERROR(EAGAIN) || video->draining) return 0;
        /* The decoder wants more input: the next packet of the video stream. */
        int read;
        while ((read = av_read_frame(video->format, video->packet)) >= 0 && video->packet->stream_index != video->stream)
            av_packet_unref(video->packet);
        if (read < 0) {
            video->draining = 1;
            avcodec_send_packet(video->codec, NULL);
            continue;
        }
        const int sent = avcodec_send_packet(video->codec, video->packet);
        av_packet_unref(video->packet);
        if (sent < 0) return 0;
    }
}

int psych_bink_video_copy_bgr0(PsychBinkVideo *video, unsigned char *pixels, size_t pitch, uint32_t rows) {
    if (!video || !video->have_picture || !pixels) return 0;
    if (video->converted_stale) {
        if (!convert(video)) return 0;
        video->converted_stale = 0;
    }
    const size_t row_bytes = (size_t)video->codec->width * 4u;
    if (pitch < row_bytes) return 0;
    if (rows > (uint32_t)video->codec->height) rows = (uint32_t)video->codec->height;
    for (uint32_t y = 0; y < rows; y++) memcpy(pixels + (size_t)y * pitch, video->converted + (size_t)y * row_bytes, row_bytes);
    return 1;
}

void psych_bink_video_close(PsychBinkVideo *video) {
    if (!video) return;
    av_frame_free(&video->frame);
    av_packet_free(&video->packet);
    avcodec_free_context(&video->codec);
    if (video->format) avformat_close_input(&video->format);
    free(video->converted);
    free(video);
}

/* A movie's audio track, whole: the index-th audio stream, decoded and converted to interleaved
 * signed 16-bit samples. */
int psych_bink_audio_decode(const char *path, unsigned index, short **samples, size_t *frames, unsigned *channels, unsigned *rate) {
    AVFormatContext *format = NULL;
    AVCodecContext *codec = NULL;
    AVFrame *frame = NULL;
    AVPacket *packet = NULL;
    short *out = NULL;
    size_t used = 0, capacity = 0;
    int stream = -1, ok = 0;
    *samples = NULL;
    if (open_movie_file(&format, path) < 0 || avformat_find_stream_info(format, NULL) < 0) goto done;
    for (unsigned i = 0, seen = 0; i < format->nb_streams; i++) {
        if (format->streams[i]->codecpar->codec_type != AVMEDIA_TYPE_AUDIO) continue;
        if (seen++ == index) { stream = (int)i; break; }
    }
    if (stream < 0) goto done;
    const AVCodec *decoder = avcodec_find_decoder(format->streams[stream]->codecpar->codec_id);
    if (!decoder || !(codec = avcodec_alloc_context3(decoder)) ||
        avcodec_parameters_to_context(codec, format->streams[stream]->codecpar) < 0 || avcodec_open2(codec, decoder, NULL) < 0)
        goto done;
    frame = av_frame_alloc();
    packet = av_packet_alloc();
    if (!frame || !packet) goto done;
#if LIBAVUTIL_VERSION_MAJOR >= 57
    const unsigned count = (unsigned)codec->ch_layout.nb_channels;
#else
    const unsigned count = (unsigned)codec->channels;
#endif
    if (!count || count > 2 || codec->sample_rate <= 0) goto done;
    for (int draining = 0;;) {
        int received = avcodec_receive_frame(codec, frame);
        if (received == 0) {
            const size_t n = (size_t)frame->nb_samples;
            if (used + n * count > capacity) {
                capacity = (used + n * count) * 2 + 65536;
                short *grown = realloc(out, capacity * sizeof *out);
                if (!grown) goto done;
                out = grown;
            }
            for (size_t s = 0; s < n; s++) {
                for (unsigned c = 0; c < count; c++) {
                    float value;
                    if (frame->format == AV_SAMPLE_FMT_FLTP) value = ((const float *)frame->data[c])[s];
                    else if (frame->format == AV_SAMPLE_FMT_FLT) value = ((const float *)frame->data[0])[s * count + c];
                    else if (frame->format == AV_SAMPLE_FMT_S16) value = ((const short *)frame->data[0])[s * count + c] / 32768.0f;
                    else if (frame->format == AV_SAMPLE_FMT_S16P) value = ((const short *)frame->data[c])[s] / 32768.0f;
                    else goto done;
                    const float scaled = value * 32767.0f;
                    out[used++] = (short)(scaled > 32767.0f ? 32767 : scaled < -32768.0f ? -32768 : (int)scaled);
                }
            }
            continue;
        }
        if (received != AVERROR(EAGAIN) || draining) break;
        int read;
        while ((read = av_read_frame(format, packet)) >= 0 && packet->stream_index != stream) av_packet_unref(packet);
        if (read < 0) { draining = 1; avcodec_send_packet(codec, NULL); continue; }
        const int sent = avcodec_send_packet(codec, packet);
        av_packet_unref(packet);
        if (sent < 0) goto done;
    }
    *samples = out; out = NULL;
    *frames = used / count;
    *channels = count;
    *rate = (unsigned)codec->sample_rate;
    ok = *frames > 0;
done:
    free(out);
    av_frame_free(&frame);
    av_packet_free(&packet);
    avcodec_free_context(&codec);
    if (format) avformat_close_input(&format);
    if (!ok) { free(*samples); *samples = NULL; }
    return ok;
}
