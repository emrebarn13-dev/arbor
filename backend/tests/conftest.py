import os
import tempfile
os.environ['ARBOR_DATA_DIR'] = tempfile.mkdtemp(prefix='arbor-test-')
