package main

import (
  pb "example.com/project/genproto/inventory"
)

type inventoryServer struct {
  pb.UnimplementedInventoryServiceServer
}

func (s *inventoryServer) GetItem(ctx context.Context, req *pb.GetItemRequest) (*pb.Item, error) {
  return nil, nil
}
