//! Glance-compatible image protocol adapter: create/list/show/download/
//! upload/delete handlers, wire models, and error mapping.

use axum::{
    Json,
    body::Body,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderValue, StatusCode, header},
    response::IntoResponse,
};
use futures_util::TryStreamExt;
use o3k_image::{ImageError, ImageRecord};
use std::sync::Arc;
use tokio_util::io::{ReaderStream, StreamReader};

use crate::{AppState, auth::require_auth_context, error::keystone_error};

#[derive(serde::Deserialize)]
pub(crate) struct CreateImageRequest {
    name: String,
    #[serde(default = "default_visibility")]
    visibility: String,
    container_format: String,
    disk_format: String,
}

#[derive(serde::Serialize)]
pub(crate) struct ImageResponse {
    id: String,
    name: String,
    owner: String,
    status: o3k_image::ImageStatus,
    visibility: String,
    container_format: String,
    disk_format: String,
    size: Option<u64>,
    checksum: Option<String>,
}

#[derive(serde::Serialize)]
pub(crate) struct ImageListResponse {
    images: Vec<ImageResponse>,
}

pub(crate) fn default_visibility() -> String {
    "private".to_owned()
}

pub(crate) fn image_response(image: ImageRecord) -> ImageResponse {
    ImageResponse {
        id: image.id.to_string(),
        name: image.name,
        owner: image.project_id,
        status: image.status,
        visibility: image.visibility,
        container_format: image.container_format,
        disk_format: image.disk_format,
        size: image.size,
        checksum: image.checksum,
    }
}

pub(crate) fn image_error(error: ImageError) -> axum::response::Response {
    match error {
        ImageError::Unauthorized => keystone_error(
            StatusCode::UNAUTHORIZED,
            "Unauthorized",
            "The request has not been authenticated.",
        ),
        ImageError::NotFound => {
            keystone_error(StatusCode::NOT_FOUND, "Not Found", "image was not found")
        }
        ImageError::Conflict => keystone_error(
            StatusCode::CONFLICT,
            "Conflict",
            "image operation is not allowed",
        ),
        ImageError::InvalidMetadata => keystone_error(
            StatusCode::BAD_REQUEST,
            "Bad Request",
            "invalid image metadata",
        ),
        ImageError::TooLarge => keystone_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Request Entity Too Large",
            "image upload exceeds the configured limit",
        ),
        ImageError::CapacityRejected => keystone_error(
            StatusCode::INSUFFICIENT_STORAGE,
            "Insufficient Storage",
            "image storage does not have enough admitted capacity",
        ),
        ImageError::QuotaExceeded {
            ref key,
            limit,
            used,
            requested,
        } => {
            let message = format!(
                "Quota exceeded for {key}: limit {limit}, used {used}, requested {requested}"
            );
            if key.resource() == "bytes" {
                keystone_error(StatusCode::PAYLOAD_TOO_LARGE, "Payload Too Large", message)
            } else {
                keystone_error(StatusCode::FORBIDDEN, "Forbidden", message)
            }
        }
        ImageError::UnsupportedFormat | ImageError::ChecksumMismatch | ImageError::InvalidPath => {
            keystone_error(
                StatusCode::BAD_REQUEST,
                "Bad Request",
                "image content or path is invalid",
            )
        }
        ImageError::OverlayFailed => keystone_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal Server Error",
            "image overlay creation failed",
        ),
        ImageError::FormatVerificationFailed => keystone_error(
            StatusCode::BAD_REQUEST,
            "Bad Request",
            "image content failed format verification",
        ),
        ImageError::Storage(_) | ImageError::CorruptMetadata(_) | ImageError::Store(_) => {
            keystone_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal Server Error",
                "image storage is unavailable",
            )
        }
        ImageError::AuditUnavailable => keystone_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Service Unavailable",
            "audit service is unavailable",
        ),
    }
}

pub(crate) async fn download_image(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(id): Path<uuid::Uuid>,
) -> axum::response::Response {
    let auth = match require_auth_context(&state, &headers) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Some(service) = &state.image else {
        return keystone_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Service Unavailable",
            "image service is not configured",
        );
    };
    match service.resolve_download(&auth, id).await {
        Ok(download) => {
            let file = tokio::fs::File::from_std(download.file);
            let stream = ReaderStream::with_capacity(file, 64 * 1024);
            let mut response = (StatusCode::OK, Body::from_stream(stream)).into_response();
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            // The image service verified this size against the canonical
            // metadata before opening the stream. Advertise it so clients can
            // perform bounded, resumable downloads without buffering the body.
            let content_length = HeaderValue::from(download.size);
            response
                .headers_mut()
                .insert(header::CONTENT_LENGTH, content_length);
            if let Ok(value) = HeaderValue::from_str(&download.checksum) {
                response
                    .headers_mut()
                    .insert("x-image-meta-checksum", value);
            }
            if let Ok(value) = HeaderValue::from_str(&download.content_md5) {
                response.headers_mut().insert("content-md5", value);
            }
            response
        }
        Err(error) => image_error(error),
    }
}

pub(crate) async fn create_image(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    request: Result<Json<CreateImageRequest>, JsonRejection>,
) -> axum::response::Response {
    let auth = match require_auth_context(&state, &headers) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Some(service) = &state.image else {
        return keystone_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Service Unavailable",
            "image service is not configured",
        );
    };
    let Ok(Json(request)) = request else {
        return keystone_error(
            StatusCode::BAD_REQUEST,
            "Bad Request",
            "invalid image metadata",
        );
    };
    match service
        .create(
            &auth,
            request.name,
            request.visibility,
            request.container_format,
            request.disk_format,
        )
        .await
    {
        Ok(image) => (StatusCode::CREATED, Json(image_response(image))).into_response(),
        Err(error) => image_error(error),
    }
}

pub(crate) async fn list_images(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    let auth = match require_auth_context(&state, &headers) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Some(service) = &state.image else {
        return keystone_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Service Unavailable",
            "image service is not configured",
        );
    };
    match service.list(&auth).await {
        Ok(images) => Json(ImageListResponse {
            images: images.into_iter().map(image_response).collect(),
        })
        .into_response(),
        Err(error) => image_error(error),
    }
}

pub(crate) async fn show_image(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(id): Path<uuid::Uuid>,
) -> axum::response::Response {
    let auth = match require_auth_context(&state, &headers) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Some(service) = &state.image else {
        return keystone_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Service Unavailable",
            "image service is not configured",
        );
    };
    match service.get(&auth, id).await {
        Ok(image) => Json(image_response(image)).into_response(),
        Err(error) => image_error(error),
    }
}

pub(crate) async fn upload_image(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(id): Path<uuid::Uuid>,
    body: Body,
) -> axum::response::Response {
    let auth = match require_auth_context(&state, &headers) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Some(service) = &state.image else {
        return keystone_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Service Unavailable",
            "image service is not configured",
        );
    };
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !content_type.starts_with("application/octet-stream") {
        return keystone_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Unsupported Media Type",
            "image content must be application/octet-stream",
        );
    }
    let declared_size = if let Some(declared) = headers.get("x-openstack-image-size") {
        let Ok(declared) = declared
            .to_str()
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or(())
        else {
            return keystone_error(
                StatusCode::BAD_REQUEST,
                "Bad Request",
                "image size header is invalid",
            );
        };
        Some(declared)
    } else {
        None
    };
    let declared_checksum = if let Some(declared) = headers.get("x-openstack-image-sha256") {
        let Ok(declared) = declared.to_str() else {
            return keystone_error(
                StatusCode::BAD_REQUEST,
                "Bad Request",
                "image checksum header is invalid",
            );
        };
        Some(declared.to_owned())
    } else {
        None
    };
    let reader = StreamReader::new(body.into_data_stream().map_err(std::io::Error::other));
    // Keep ownership of the body and upload cleanup outside the request
    // handler future. Axum may drop this handler when the client disconnects;
    // a spawned task then continues consuming the body and lets
    // `upload_reader` run its normal cleanup path. Runtime shutdown still
    // relies on the durable receiving record and startup reconciliation.
    match upload_with_detached_worker(
        Arc::clone(service),
        auth,
        id,
        reader,
        declared_size,
        declared_checksum,
    )
    .await
    {
        Ok(Ok(_)) => StatusCode::NO_CONTENT.into_response(),
        Ok(Err(error)) => image_error(error),
        Err(error) => {
            tracing::error!(error = %error, "image upload worker failed");
            keystone_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal Server Error",
                "image upload worker failed",
            )
        }
    }
}

async fn upload_with_detached_worker<R>(
    service: Arc<o3k_image::ImageService>,
    auth: o3k_kernel::AuthContext,
    id: uuid::Uuid,
    reader: R,
    declared_size: Option<u64>,
    declared_checksum: Option<String>,
) -> Result<Result<ImageRecord, ImageError>, tokio::task::JoinError>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        service
            .upload_reader(
                &auth,
                id,
                reader,
                declared_size,
                declared_checksum.as_deref(),
            )
            .await
    })
    .await
}

pub(crate) async fn delete_image(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(id): Path<uuid::Uuid>,
) -> axum::response::Response {
    let auth = match require_auth_context(&state, &headers) {
        Ok(auth) => auth,
        Err(response) => return response,
    };
    let Some(service) = &state.image else {
        return keystone_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Service Unavailable",
            "image service is not configured",
        );
    };
    match service.delete(&auth, id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => image_error(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Bytes;
    use o3k_kernel::{AuthContext, OwnershipScope, Principal, PrincipalId, ScopeId, UserPrincipal};
    use o3k_store::{ImageRepository, QuotaRepository};
    use tokio::sync::mpsc;
    use tokio_util::io::StreamReader;

    fn test_auth() -> AuthContext {
        AuthContext::new(
            Principal::User(UserPrincipal::new(
                PrincipalId::new_unchecked("admin-user"),
                "admin",
                None,
            )),
            OwnershipScope::project(
                ScopeId::new_unchecked("admin-project"),
                Some("admin".to_owned()),
                None,
            ),
            vec!["admin".to_owned(), "member".to_owned()],
            0,
            u64::MAX,
            "upload-cancel-audit",
            "upload-cancel-request",
            None,
        )
    }

    #[tokio::test]
    async fn cancelled_worker_cleans_receiving_upload() -> Result<(), Box<dyn std::error::Error>> {
        let root =
            std::env::temp_dir().join(format!("o3k-api-image-cancel-{}", uuid::Uuid::now_v7()));
        let store = Arc::new(o3k_store::testkit::open_memory().await?);
        let service = Arc::new(
            o3k_image::ImageService::open_for_test(
                &root,
                o3k_image::DEFAULT_MAX_UPLOAD_BYTES,
                store.clone(),
            )
            .await?,
        );
        let auth = test_auth();
        let image = service
            .create(
                &auth,
                "cancelled-image".to_owned(),
                "private".to_owned(),
                "bare".to_owned(),
                "raw".to_owned(),
            )
            .await?;

        let (sender, receiver) = mpsc::channel::<Result<Bytes, std::io::Error>>(2);
        let stream = futures_util::stream::unfold(receiver, |mut receiver| async {
            receiver.recv().await.map(|item| (item, receiver))
        });
        let reader = StreamReader::new(stream);
        let request_task = tokio::spawn(upload_with_detached_worker(
            service,
            auth,
            image.id,
            reader,
            Some(7),
            None,
        ));
        sender.send(Ok(Bytes::from_static(b"par"))).await?;

        let receiving = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let rows = store.list_image_receiving().await?;
                if !rows.is_empty() {
                    return Ok::<_, o3k_store::StoreError>(rows);
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        let upload_id = receiving[0].upload_id;
        request_task.abort();
        drop(request_task);
        sender
            .send(Err(std::io::Error::other("client disconnected")))
            .await?;
        drop(sender);

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if store.list_image_receiving().await?.is_empty() {
                    return Ok::<_, o3k_store::StoreError>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        assert!(store.list_pending_image_publications().await?.is_empty());
        let operation_id = format!("o3k:image:upload:{upload_id}");
        let reservation = store
            .get_reservation_for_operation(&operation_id)
            .await?
            .ok_or_else(|| std::io::Error::other("upload reservation missing after cleanup"))?;
        assert_eq!(reservation.state, o3k_kernel::ReservationState::Released);
        let content = root.join("content");
        if let Ok(entries) = std::fs::read_dir(content) {
            for entry in entries {
                assert!(!entry?.file_name().to_string_lossy().contains("upload-"));
            }
        }
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
}
