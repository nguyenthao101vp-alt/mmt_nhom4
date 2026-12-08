import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from TV5_EdgeAI_Pipeline.ffmpeg_processor import FFmpegError, verify_clip_output


class VerifyClipOutputTests(unittest.TestCase):
    def probe_result(self, codec="h264", duration=12.0, returncode=0):
        return subprocess.CompletedProcess(
            args=["ffprobe"],
            returncode=returncode,
            stdout=json.dumps({
                "format": {"duration": str(duration)},
                "streams": [{"codec_type": "video", "codec_name": codec}],
            }),
            stderr="",
        )

    def run_verify(self, path, result):
        with patch(
            "TV5_EdgeAI_Pipeline.ffmpeg_processor.check_ffmpeg",
            return_value="ffmpeg",
        ), patch(
            "TV5_EdgeAI_Pipeline.ffmpeg_processor._check_ffprobe",
            return_value="ffprobe",
        ), patch(
            "TV5_EdgeAI_Pipeline.ffmpeg_processor.subprocess.run",
            return_value=result,
        ):
            verify_clip_output(path, max_duration=15.0)

    def test_accepts_valid_h264_clip_within_duration(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "clip.mp4"
            path.write_bytes(b"video")

            self.run_verify(path, self.probe_result())

    def test_rejects_non_h264_clip(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "clip.mp4"
            path.write_bytes(b"video")

            with self.assertRaisesRegex(FFmpegError, "không dùng H.264"):
                self.run_verify(path, self.probe_result(codec="mpeg4"))

    def test_rejects_clip_longer_than_requested(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "clip.mp4"
            path.write_bytes(b"video")

            with self.assertRaisesRegex(FFmpegError, "Thời lượng"):
                self.run_verify(path, self.probe_result(duration=15.1))


if __name__ == "__main__":
    unittest.main()
