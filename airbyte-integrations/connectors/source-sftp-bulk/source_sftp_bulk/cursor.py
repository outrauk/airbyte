#
# Copyright (c) 2023 Airbyte, Inc., all rights reserved.
#

from airbyte_cdk.sources.file_based.stream.cursor.default_file_based_cursor import DefaultFileBasedCursor


class Cursor(DefaultFileBasedCursor):
    # Outra: the CDK default is 10,000 files. Once the history is full, files that fell out of it are re-read if they
    # are inside the days_to_sync_if_history_is_full window, producing duplicates. 100K gives a wide buffer for bulk
    # backfills. The history travels in the state message (~170 bytes/file), so keep this proportionate.
    DEFAULT_MAX_HISTORY_SIZE = 100_000
