package org.jak_linux.dns66;

import android.content.Context;
import android.content.res.AssetManager;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.util.Log;

import org.junit.Before;
import org.junit.Test;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.invocation.InvocationOnMock;
import org.mockito.stubbing.Answer;

import java.io.Closeable;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.util.function.Predicate;

import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Created by jak on 07/04/17.
 */
public class FileHelperTest {
    Context mockContext;
    AssetManager mockAssets;
    int testResult;

    @Before
    public void setUp() {
        mockContext = mock(Context.class);
        mockAssets = mock(AssetManager.class);
        testResult = 0;

        when(mockContext.getAssets()).thenReturn(mockAssets);
    }

    @Test
    public void testGetItemFile() throws Exception {
        File file = new File("/dir/");
        when(mockContext.getExternalFilesDir(null)).thenReturn(file);

        Configuration.Item item = new Configuration.Item();
        item.location = "http://example.com/";
        assertEquals(new File("/dir/http%3A%2F%2Fexample.com%2F"), FileHelper.getItemFile(mockContext, item));

        item.location = "https://example.com/";
        assertEquals(new File("/dir/https%3A%2F%2Fexample.com%2F"), FileHelper.getItemFile(mockContext, item));

        item.location = "file:/myfile";
        assertNull(FileHelper.getItemFile(mockContext, item));

        item.location = "file:myfile";
        assertNull(FileHelper.getItemFile(mockContext, item));

        item.location = "ahost.com";
        assertNull(FileHelper.getItemFile(mockContext, item));
    }

    @Test
    public void testOpenItemFile() throws Exception {
        Configuration.Item item = new Configuration.Item();
        item.location = "hexample.com";
        assertNull(FileHelper.openItemFile(mockContext, item));
    }

    @Test
    public void testOpenRead_existingFile() throws Exception {
        FileInputStream stream = mock(FileInputStream.class);
        when(mockContext.openFileInput(anyString())).thenReturn(stream);
        when(mockAssets.open(anyString())).thenThrow(new IOException());

        assertSame(stream, FileHelper.openRead(mockContext, "file"));
    }

    @Test
    public void testOpenRead_fallbackToAsset() throws Exception {
        FileInputStream stream = mock(FileInputStream.class);
        when(mockContext.openFileInput(anyString())).thenThrow(new FileNotFoundException("Test"));
        when(mockAssets.open(anyString())).thenReturn(stream);

        assertSame(stream, FileHelper.openRead(mockContext, "file"));
    }

    @Test
    public void testOpenWrite() throws Exception {
        File file = mock(File.class);
        File file2 = mock(File.class);
        FileOutputStream fos = mock(FileOutputStream.class);
        when(mockContext.getFileStreamPath(eq("filename"))).thenReturn(file);
        when(mockContext.getFileStreamPath(eq("filename.bak"))).thenReturn(file2);
        when(mockContext.openFileOutput(eq("filename"), anyInt())).thenReturn(fos);

        assertSame(fos, FileHelper.openWrite(mockContext, "filename"));

        verify(file).renameTo(file2);
        verify(mockContext).openFileOutput(eq("filename"), anyInt());
    }

    @Test
    public void testLoadDefaultSettings() throws Exception {
        InputStream mockInStream = mock(InputStream.class);
        Configuration mockConfig = mock(Configuration.class);
        when(mockAssets.open(anyString())).thenReturn(mockInStream);
        when(mockContext.getAssets()).thenReturn(mockAssets);

        try (MockedStatic<Configuration> configuration = Mockito.mockStatic(Configuration.class)) {
            configuration.when(() -> Configuration.read(any(Reader.class))).thenReturn(mockConfig);

            assertSame(mockConfig, FileHelper.loadDefaultSettings(mockContext));
            verify(mockAssets).open(anyString());
        }
    }

    @Test
    public void testPoll_retryInterrupt() throws Exception {
        try (MockedStatic<Os> os = Mockito.mockStatic(Os.class)) {
            os.when(() -> Os.poll(any(), anyInt())).then(new Answer<Integer>() {
                @Override
                public Integer answer(InvocationOnMock invocation) throws Throwable {
                    // First try fails with EINTR, second returns success.
                    // Android unit-test stubs leave OsConstants at 0, so EINTR is 0.
                    if (testResult++ == 0) {
                        throw new ErrnoException("poll", OsConstants.EINTR);
                    }
                    return 0;
                }
            });

            assertEquals(0, FileHelper.poll(null, 0));
            assertEquals(2, testResult);
        }
    }

    @Test
    public void testPoll_interrupted() throws Exception {
        Thread.currentThread().interrupt();
        try {
            FileHelper.poll(null, 0);
            fail("Did not interrupt");
        } catch (InterruptedException e) {
            // expected
        }
    }

    @Test
    public void testPoll_fault() throws Exception {
        final ErrnoException e = new ErrnoException("foo", 42);
        Predicate<ErrnoException> previous = FileHelper.pollRetry;
        // SDK stubs store 0 in every errno, which compares equal to EINTR.
        FileHelper.pollRetry = error -> false;
        try (MockedStatic<Os> os = Mockito.mockStatic(Os.class)) {
            os.when(() -> Os.poll(any(), anyInt())).then(new Answer<Integer>() {
                @Override
                public Integer answer(InvocationOnMock invocation) throws Throwable {
                    testResult++;
                    throw e;
                }
            });

            try {
                FileHelper.poll(null, 0);
                fail("Did not throw");
            } catch (ErrnoException e1) {
                assertSame(e, e1);
            }
            assertEquals(1, testResult);
        } finally {
            FileHelper.pollRetry = previous;
        }
    }

    @Test
    public void testPoll_success() throws Exception {
        try (MockedStatic<Os> os = Mockito.mockStatic(Os.class)) {
            os.when(() -> Os.poll(any(), anyInt())).then(new CountingAnswer(42));
            assertEquals(42, FileHelper.poll(null, 0));
            assertEquals(1, testResult);
        }
    }

    @Test
    public void testCloseOrWarn_fileDescriptor() throws Exception {
        FileDescriptor fd = mock(FileDescriptor.class);
        try (MockedStatic<Log> log = Mockito.mockStatic(Log.class);
             MockedStatic<Os> os = Mockito.mockStatic(Os.class)) {
            log.when(() -> Log.e(anyString(), anyString(), any(Throwable.class))).then(new CountingAnswer(0));

            testResult = 0;
            assertNull(FileHelper.closeOrWarn((FileDescriptor) null, "tag", "msg"));
            assertEquals(0, testResult);

            testResult = 0;
            assertNull(FileHelper.closeOrWarn(fd, "tag", "msg"));
            assertEquals(0, testResult);

            testResult = 0;
            os.when(() -> Os.close(any(FileDescriptor.class))).thenThrow(new ErrnoException("close", 0));
            assertNull(FileHelper.closeOrWarn(fd, "tag", "msg"));
            assertEquals(1, testResult);
        }
    }

    @Test
    public void testCloseOrWarn_closeable() throws Exception {
        Closeable closeable = mock(Closeable.class);
        try (MockedStatic<Log> log = Mockito.mockStatic(Log.class)) {
            log.when(() -> Log.e(anyString(), anyString(), any(Throwable.class))).then(new CountingAnswer(0));

            testResult = 0;
            assertNull(FileHelper.closeOrWarn((Closeable) null, "tag", "msg"));
            assertEquals(0, testResult);

            testResult = 0;
            assertNull(FileHelper.closeOrWarn(closeable, "tag", "msg"));
            assertEquals(0, testResult);

            doThrow(new IOException("Foobar")).when(closeable).close();

            testResult = 0;
            assertNull(FileHelper.closeOrWarn(closeable, "tag", "msg"));
            assertEquals(1, testResult);
        }
    }

    private class CountingAnswer implements Answer<Object> {

        private final Object result;

        public CountingAnswer(Object result) {
            this.result = result;
        }

        @Override
        public Object answer(InvocationOnMock invocation) throws Throwable {
            testResult++;
            return result;
        }
    }
}
