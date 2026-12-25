use cosmwasm_std::{entry_point, Deps, DepsMut, Env, MessageInfo, Response, StdResult};
use cw_storage_plus::Item;

pub const VALUE: Item<u64> = Item::new("value");

#[entry_point]
pub fn query(deps: Deps, _env: Env, _msg: ()) -> StdResult<u64> {
    Ok(VALUE.may_load(deps.storage)?.unwrap_or(0))
}

pub fn set(deps: DepsMut, _info: MessageInfo, value: u64) -> StdResult<Response> {
    VALUE.save(deps.storage, &value)?;
    Ok(Response::new())
}
