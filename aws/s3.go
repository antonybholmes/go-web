package aws

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	sysdb "github.com/antonybholmes/go-sys/db"
	sysfiles "github.com/antonybholmes/go-sys/files"
	"github.com/antonybholmes/go-sys/log"
	"github.com/antonybholmes/go-web"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/gin-gonic/gin"
)

type (

	// S3Bucket represents an S3 bucket with its name, display name, and region.
	S3Bucket struct {
		Name        string `yaml:"name" db:"name" json:"name"` // Shadows UUIDEntity.Name and omits it from JSON
		DisplayName string `yaml:"displayName" db:"display_name" json:"displayName,omitempty"`
		Region      string `yaml:"region" db:"region" json:"region,omitempty"`
	}

	S3DBBucket struct {
		sysdb.UUIDEntity
		S3Bucket
		Name string `db:"name" json:"-"` // Shadows UUIDEntity.Name and omits it from JSON
	}

	S3Store struct {
		client *s3.Client
		bucket *S3Bucket
	}
)

const (
	ContentTypeHeader = "Content-Type"
)

func NewS3Store(client *s3.Client, bucket *S3Bucket) *S3Store {
	return &S3Store{
		client: client,
		bucket: bucket,
	}
}

// Bucket returns the name of the S3 bucket associated with the store.
func (s *S3Store) Bucket() *S3Bucket {
	return s.bucket
}

// Upload uploads a file to S3 with the specified key and content.
// The content type is determined based on the file extension.
func (s *S3Store) Upload(ctx context.Context,
	key string,
	body io.ReadSeeker,
) error {

	// Determine the content type based on the file extension
	contentType := sysfiles.DetectContentType(key)

	input := s3.PutObjectInput{
		Bucket:      aws.String(s.bucket.Name),
		Key:         aws.String(key),
		Body:        body,
		ContentType: aws.String(contentType),
	}

	_, err := s.client.PutObject(ctx, &input)

	if err != nil {
		return fmt.Errorf("put S3 object: %w", err)
	}

	log.Debug().Msgf("Uploaded S3 object: %s", key)

	return nil
}

// Zip a set of files and upload the resulting archive to S3.
// Returns the size of the uploaded ZIP file in bytes and any error encountered.
func (s *S3Store) ZipAndUpload(ctx context.Context,
	key string,
	filepaths []string) (int64, error) {
	// 1. Create a temporary file for the ZIP
	tmpZip, err := os.CreateTemp("", "upload-*.zip")
	if err != nil {
		return 0, fmt.Errorf("create temp file: %w", err)
	}

	// Clean up the temp file from disk when done
	defer os.Remove(tmpZip.Name())
	defer tmpZip.Close()

	// 2. Write all local files into the ZIP
	zipWriter := zip.NewWriter(tmpZip)
	for _, filepath := range filepaths {
		if err := sysfiles.AddFileToZip(zipWriter, filepath); err != nil {
			return 0, err
		}
	}

	// Must close zipWriter before uploading so the ZIP footer is written
	if err := zipWriter.Close(); err != nil {
		return 0, fmt.Errorf("close zip writer: %w", err)
	}

	// 3. Rewind the temp file back to the beginning so S3 can read it
	if _, err := tmpZip.Seek(0, io.SeekStart); err != nil {
		return 0, fmt.Errorf("rewind temp file: %w", err)
	}

	// get file size
	fileInfo, err := tmpZip.Stat()
	if err != nil {
		return 0, fmt.Errorf("stat temp file: %w", err)
	}
	fileSizeBytes := fileInfo.Size()

	// 4. Upload to S3
	if err := s.Upload(ctx, key, tmpZip); err != nil {
		return 0, fmt.Errorf("upload zip to S3: %w", err)
	}
	return fileSizeBytes, nil
}

// ObjectReader returns an io.ReadCloser for reading the contents of an S3 object.
// The caller is responsible for closing the reader.
func (s *S3Store) ObjectReader(ctx context.Context, key string) (io.ReadCloser, error) {
	log.Debug().
		Str("key", key).
		Str("bucket", s.bucket.Name).
		Msg("Reading S3 object")
	input := s3.GetObjectInput{
		Bucket: aws.String(s.bucket.Name),
		Key:    aws.String(key),
	}

	output, err := s.client.GetObject(ctx, &input)

	if err != nil {
		return nil, fmt.Errorf("get S3 object: %w", err)
	}

	return output.Body, nil
}

// DownloadFile downloads an S3 object to a local file and returns the destination path.
// If a dir path is given, file is saved with the S3 key's base name. If the path
// includes a file name, that path is used as the destination file path.
func (s *S3Store) DownloadFile(ctx context.Context, key string, filepath string) (string, error) {
	// key file name is unique so can strip it

	// download file to mem
	src, err := s.ObjectReader(ctx, key)
	if err != nil {
		return "", err
	}
	defer src.Close()

	file, filepath, err := CreateFile(filepath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	// copy downloaded content to local file
	_, err = io.Copy(file, src)
	if err != nil {
		return "", err
	}

	return filepath, nil
}

// CreateFile creates a local file for the given S3 key and destination path.
// If the path ends with a slash, it is treated as a directory and the key's base name is appended.
// Returns the created file, the final file path, and any error encountered.
func CreateFile(filepath string) (*os.File, string, error) {
	// If path ends with slash, treat as folder and append the key's base name.
	// Otherwise, treat path as the full destination file path.
	if strings.HasSuffix(filepath, "/") {
		return nil, "", fmt.Errorf("filepath cannot be a directory")
	}

	// Make sure the destination directory exists.
	dir := path.Dir(filepath)
	if err := os.MkdirAll(dir, sysfiles.FileModeOwnerFullGroupOtherReadEnter); err != nil {
		return nil, "", err
	}

	// create local file
	file, err := os.Create(filepath)
	if err != nil {
		return nil, "", err
	}
	return file, filepath, nil
}

// StreamZip streams the specified S3 objects as a ZIP archive to the HTTP response.
func (s *S3Store) DownloadZip(ctx context.Context, keys []string, filepath string) (string, error) {
	ext := sysfiles.FileExt(filepath)

	if ext != "zip" {
		return "", fmt.Errorf("file extension must be .zip")
	}

	file, filepath, err := CreateFile(filepath)
	if err != nil {
		return "", err
	}
	defer file.Close()

	if err := s.writeFilesToZip(ctx, keys, file); err != nil {
		return "", err
	}

	return filepath, nil
}

// StreamZip streams the specified S3 objects as a ZIP archive to the HTTP response.
func (s *S3Store) StreamZip(c *gin.Context, keys []string, filename string) {
	c.Header(web.HeaderContentType, web.MimeTypeZip)
	c.Header(web.HeaderContentDisposition, `attachment; filename="`+filename+`"`)

	ctx := c.Request.Context()

	if err := s.writeFilesToZip(ctx, keys, c.Writer); err != nil {
		web.InternalErrorResp(c, err)
	}
}

// Given a set of object keys, WriteFilesToZip writes them into a ZIP writer.
func (s *S3Store) writeFilesToZip(ctx context.Context, keys []string, writer io.Writer) error {
	zipWriter := zip.NewWriter(writer)
	defer zipWriter.Close()

	for _, key := range keys {
		src, err := s.ObjectReader(ctx, key)
		if err != nil {
			return err
		}

		// header := &zip.FileHeader{
		// 	Name:   key,
		// 	Method: zip.Deflate,
		// }
		// entry, err := zipWriter.CreateHeader(header)
		// if err != nil {
		// 	src.Close()
		// 	return err
		// }

		// We use path instead of filepath because S3 keys always use forward slashes.
		zipFile, err := zipWriter.Create(path.Base(key))
		if err != nil {
			src.Close()
			return err
		}

		_, copyErr := io.Copy(zipFile, src)
		closeErr := src.Close()

		if copyErr != nil {
			return copyErr
		}

		if closeErr != nil {
			return closeErr
		}
	}

	return nil
}

func (s *S3Store) Delete(ctx context.Context, key string) error {
	input := s3.DeleteObjectInput{
		Bucket: aws.String(s.bucket.Name),
		Key:    aws.String(key),
	}

	_, err := s.client.DeleteObject(ctx, &input)

	if err != nil {
		return fmt.Errorf("delete S3 object: %w", err)
	}

	return nil
}

// List returns a list of S3 object keys with the specified prefix.
func (s *S3Store) List(ctx context.Context, prefix string) ([]s3types.Object, error) {
	input := s3.ListObjectsV2Input{
		Bucket: aws.String(s.bucket.Name),
		Prefix: aws.String(prefix),
	}

	output, err := s.client.ListObjectsV2(ctx, &input)

	if err != nil {
		return nil, fmt.Errorf("list S3 objects: %w", err)
	}

	objects := make([]s3types.Object, 0, len(output.Contents))
	for _, object := range output.Contents {
		objects = append(objects, object)
	}

	return objects, nil
}

func (s *S3Store) Copy(ctx context.Context, sourceKey, destinationKey string) error {
	input := s3.CopyObjectInput{
		Bucket:     aws.String(s.bucket.Name),
		CopySource: aws.String(path.Join(s.bucket.Name, sourceKey)),
		Key:        aws.String(destinationKey),
	}

	_, err := s.client.CopyObject(ctx, &input)

	if err != nil {
		return fmt.Errorf("copy S3 object: %w", err)
	}

	return nil
}

func (s *S3Store) Move(ctx context.Context, sourceKey, destinationKey string) error {
	if err := s.Copy(ctx, sourceKey, destinationKey); err != nil {
		return fmt.Errorf("move S3 object: %w", err)
	}

	if err := s.Delete(ctx, sourceKey); err != nil {
		return fmt.Errorf("move S3 object: %w", err)
	}

	return nil
}

func FormatPrefix(prefix string) string {

	// Prefix must end with a "/" to be a valid partial SSM parameter path.
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}

	return prefix
}
