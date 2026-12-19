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

use crate::{AppState, auth::require_project_auth_context, error::keystone_error};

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
            StatusCode::FORBIDDEN,
            "Forbidden",
            "The request is not authorized for this image operation.",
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
    let auth = match require_project_auth_context(&state, &headers).await {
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
    let auth = match require_project_auth_context(&state, &headers).await {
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
    let auth = match require_project_auth_context(&state, &headers).await {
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
    let auth = match require_project_auth_context(&state, &headers).await {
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
    let auth = match require_project_auth_context(&state, &headers).await {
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
    let task = tokio::spawn({
        let service = Arc::clone(service);
        let auth = auth.clone();
        async move {
            // Heap-pin the authenticated wrapper as well as the service's
            // publication state machine.  Keeping the wrapper inline in this
            // spawned future still makes the worker frame large enough to
            // overflow the default Tokio thread stack in API integration
            // tests.
            Box::pin(service.upload_reader(
                &auth,
                id,
                reader,
                declared_size,
                declared_checksum.as_deref(),
            ))
            .await
        }
    });
    match task.await {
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

pub(crate) async fn delete_image(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(id): Path<uuid::Uuid>,
) -> axum::response::Response {
    let auth = match require_project_auth_context(&state, &headers).await {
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
