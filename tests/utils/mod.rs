// Copyright (c) 2024 DSR Corporation, Denver, Colorado.
// https://www.dsr-corporation.com
// SPDX-License-Identifier: Apache-2.0

#![allow(unused)]

use serde_json::{Map, Value};

pub mod fixtures;

/// Asks for each claim in `claims`, at every level.
pub fn all_of(claims: &Value) -> Map<String, Value> {
    fn ask(claim: &Value) -> Value {
        match claim {
            Value::Object(members) => members.iter().map(|(k, v)| (k.clone(), ask(v))).collect(),
            Value::Array(elements) => elements.iter().map(ask).collect(),
            _ => Value::Bool(true),
        }
    }
    ask(claims).as_object().unwrap().clone()
}
