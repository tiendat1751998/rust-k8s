output "backups_bucket_id" {
  value = aws_s3_bucket.worm["backups"].id
}

output "backups_bucket_arn" {
  value = aws_s3_bucket.worm["backups"].arn
}

output "audit_siem_bucket_id" {
  value = aws_s3_bucket.worm["audit_siem"].id
}

output "audit_siem_bucket_arn" {
  value = aws_s3_bucket.worm["audit_siem"].arn
}

output "pty_recordings_bucket_id" {
  value = aws_s3_bucket.worm["pty_recordings"].id
}

output "pty_recordings_bucket_arn" {
  value = aws_s3_bucket.worm["pty_recordings"].arn
}
